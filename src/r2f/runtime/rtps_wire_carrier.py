"""Isolated loopback RTPS 2.x wire carrier for S5_WIRE_CDR_PAYLOAD fuzzing.

Strictly scoped to local sandboxed QA: spawns local ROS 2 rclpy publisher and
subscriber processes inside an isolated ``unshare -Urn`` network namespace
(loopback ``127.0.0.1`` only), captures an authentic RTPS ``DATA`` template
over ``lo``, injects mutated ``DATA`` or ``DATA_FRAG`` UDP datagrams, records
subscriber callbacks/crashes, and sends post-mutation healthy probes to detect
DoS/hang conditions.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

RTPS_MAGIC = b"RTPS"
SUBMSG_PAD = 0x01
SUBMSG_INFO_TS = 0x09
SUBMSG_INFO_DST = 0x0E
SUBMSG_DATA = 0x15
SUBMSG_DATA_FRAG = 0x16

# RTPS DATA flags
FLAG_ENDIAN_LE = 0x01
FLAG_INLINE_QOS = 0x02
FLAG_DATA_PRESENT = 0x04
FLAG_KEY_PRESENT = 0x08

# Standard CDR encapsulation kinds (big-endian 2-byte identifiers)
ENCAP_CDR_BE = b"\x00\x00"
ENCAP_CDR_LE = b"\x00\x01"
ENCAP_PL_CDR_BE = b"\x00\x02"
ENCAP_PL_CDR_LE = b"\x00\x03"
ENCAP_CDR2_BE = b"\x00\x06"
ENCAP_CDR2_LE = b"\x00\x07"
ENCAP_D_CDR2_BE = b"\x00\x08"
ENCAP_D_CDR2_LE = b"\x00\x09"
ENCAP_PL_CDR2_BE = b"\x00\x0A"
ENCAP_PL_CDR2_LE = b"\x00\x0B"

SUPPORTED_MSG_TYPES = ("String", "Bool", "Float64", "UInt8MultiArray")

_FASTDDS_UDPV4_XML = """<?xml version="1.0" encoding="UTF-8" ?>
<profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">
  <transport_descriptors>
    <transport_descriptor>
      <transport_id>r2f_s5_udpv4_only</transport_id>
      <type>UDPv4</type>
    </transport_descriptor>
  </transport_descriptors>
  <participant profile_name="r2f_s5_udp_only" is_default_profile="true">
    <rtps>
      <useBuiltinTransports>false</useBuiltinTransports>
      <userTransports>
        <transport_id>r2f_s5_udpv4_only</transport_id>
      </userTransports>
    </rtps>
  </participant>
</profiles>
"""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _signal_name(returncode: int | None) -> str | None:
    if returncode is None:
        return None
    if returncode < 0:
        sig = -returncode
    elif returncode >= 128:
        sig = returncode - 128
    else:
        return None
    try:
        return signal.Signals(sig).name
    except ValueError:
        return f"SIG{sig}"


@dataclass(frozen=True)
class RtpsDataTemplate:
    """Parsed authentic RTPS DATA packet captured from local loopback."""

    raw_packet: bytes
    src_port: int
    dst_port: int
    header: bytes
    prefix_submessages: bytes
    data_offset: int
    data_flags: int
    extra_flags: int
    octets_to_inline_qos: int
    reader_entity_id: bytes
    writer_entity_id: bytes
    writer_seq_num: int
    inline_qos: bytes
    encapsulation_kind: bytes
    encapsulation_options: bytes
    cdr_payload: bytes

    def to_summary(self) -> dict[str, Any]:
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "reader_entity_id": self.reader_entity_id.hex(),
            "writer_entity_id": self.writer_entity_id.hex(),
            "writer_seq_num": self.writer_seq_num,
            "data_flags": self.data_flags,
            "encapsulation_kind": self.encapsulation_kind.hex(),
            "encapsulation_options": self.encapsulation_options.hex(),
            "cdr_payload_len": len(self.cdr_payload),
            "raw_len": len(self.raw_packet),
            "raw_hex": self.raw_packet.hex(),
            "raw_sha256": _sha256_bytes(self.raw_packet),
        }


def parse_rtps_data_packet(
    packet: bytes,
    *,
    src_port: int = 0,
    dst_port: int = 0,
    require_user_writer: bool = True,
) -> RtpsDataTemplate | None:
    """Parse an RTPS 2.x UDP payload and extract the first matching DATA submessage."""
    if len(packet) < 24 or not packet.startswith(RTPS_MAGIC):
        return None
    header = packet[:20]
    offset = 20
    while offset + 4 <= len(packet):
        sm_id, flags, raw_otn = struct.unpack("<BBH", packet[offset : offset + 4])
        little_endian = bool(flags & FLAG_ENDIAN_LE)
        endian = "<" if little_endian else ">"
        octets_to_next = raw_otn if little_endian else struct.unpack(">H", packet[offset + 2 : offset + 4])[0]
        sm_end = len(packet) if octets_to_next == 0 else offset + 4 + octets_to_next
        if sm_end > len(packet):
            return None

        if sm_id == SUBMSG_DATA:
            body = packet[offset + 4 : sm_end]
            if len(body) >= 20:
                extra_flags, octets_to_iqos = struct.unpack(endian + "HH", body[:4])
                reader_eid = body[4:8]
                writer_eid = body[8:12]
                sn_high, sn_low = struct.unpack(endian + "iI", body[12:20])
                seq_num = (sn_high << 32) | sn_low

                # User writers have entityKind 0x02 (with key) or 0x03 (no key).
                if not require_user_writer or writer_eid[3] in (0x02, 0x03):
                    cursor = 4 + octets_to_iqos
                    if cursor < 20 or cursor > len(body):
                        cursor = 20
                    inline_qos = b""
                    if flags & FLAG_INLINE_QOS:
                        iq_start = cursor
                        while cursor + 4 <= len(body):
                            pid, plen = struct.unpack(endian + "HH", body[cursor : cursor + 4])
                            cursor += 4
                            if pid == 0x0001:  # PID_SENTINEL
                                break
                            cursor += plen
                        inline_qos = body[iq_start:cursor]
                    serialized = body[cursor:]
                    encap_kind = serialized[:2] if len(serialized) >= 2 else b""
                    encap_opts = serialized[2:4] if len(serialized) >= 4 else b""
                    cdr_payload = serialized[4:] if len(serialized) >= 4 else b""
                    return RtpsDataTemplate(
                        raw_packet=packet,
                        src_port=src_port,
                        dst_port=dst_port,
                        header=header,
                        prefix_submessages=packet[20:offset],
                        data_offset=offset,
                        data_flags=flags,
                        extra_flags=extra_flags,
                        octets_to_inline_qos=octets_to_iqos,
                        reader_entity_id=reader_eid,
                        writer_entity_id=writer_eid,
                        writer_seq_num=seq_num,
                        inline_qos=inline_qos,
                        encapsulation_kind=encap_kind,
                        encapsulation_options=encap_opts,
                        cdr_payload=cdr_payload,
                    )

        if octets_to_next == 0:
            break
        offset = sm_end
    return None


def _pack_seq_num(seq_num: int, endian: str = "<") -> bytes:
    high = (seq_num >> 32) & 0xFFFFFFFF
    if high >= 0x80000000:
        high -= 0x100000000
    low = seq_num & 0xFFFFFFFF
    return struct.pack(endian + "iI", high, low)


def build_rtps_data_packet(
    template: RtpsDataTemplate,
    *,
    seq_num: int,
    cdr_payload: bytes | None = None,
    encapsulation_kind: bytes | None = None,
    encapsulation_options: bytes | None = None,
    data_flags: int | None = None,
    raw_serialized_payload: bytes | None = None,
    extra_flags: int | None = None,
    octets_to_inline_qos: int | None = None,
    inline_qos: bytes | None = None,
    pad_to_4: bool = True,
    keep_prefix_submessages: bool = True,
) -> bytes:
    """Build an RTPS DATA UDP packet derived from an authentic captured template."""
    flags = (FLAG_ENDIAN_LE | FLAG_DATA_PRESENT) if data_flags is None else (data_flags & 0xFF)
    endian = "<" if (flags & FLAG_ENDIAN_LE) else ">"
    xflags = template.extra_flags if extra_flags is None else (extra_flags & 0xFFFF)
    iqos = b"" if inline_qos is None else inline_qos
    oct_iqos = 16 if octets_to_inline_qos is None else (octets_to_inline_qos & 0xFFFF)

    if raw_serialized_payload is not None:
        serialized = raw_serialized_payload
    else:
        ek = template.encapsulation_kind if encapsulation_kind is None else encapsulation_kind
        eo = template.encapsulation_options if encapsulation_options is None else encapsulation_options
        payload = template.cdr_payload if cdr_payload is None else cdr_payload
        serialized = ek + eo + payload

    body = (
        struct.pack(endian + "HH", xflags, oct_iqos)
        + template.reader_entity_id
        + template.writer_entity_id
        + _pack_seq_num(seq_num, endian)
        + iqos
        + serialized
    )
    if pad_to_4 and (len(body) % 4):
        body += b"\x00" * (4 - (len(body) % 4))

    octets_to_next = len(body) if len(body) <= 0xFFFF else 0
    sm_header = struct.pack(endian + "BBH", SUBMSG_DATA, flags, octets_to_next)
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    return template.header + prefix + sm_header + body


def build_rtps_data_frag_packets(
    template: RtpsDataTemplate,
    *,
    seq_num: int,
    fragments: list[bytes],
    sample_size: int,
    fragment_size: int,
    starting_nums: list[int] | None = None,
    fragments_in_submessage: list[int] | None = None,
    data_frag_flags: int | None = None,
    pad_to_4: bool = True,
    keep_prefix_submessages: bool = True,
) -> list[bytes]:
    """Build one or more RTPS DATA_FRAG (0x16) packets derived from a template."""
    flags = FLAG_ENDIAN_LE if data_frag_flags is None else (data_frag_flags & 0xFF)
    endian = "<" if (flags & FLAG_ENDIAN_LE) else ">"
    prefix = template.prefix_submessages if keep_prefix_submessages else b""
    packets: list[bytes] = []

    for idx, frag_bytes in enumerate(fragments):
        frag_start = (idx + 1) if starting_nums is None else starting_nums[idx]
        frags_in_sm = 1 if fragments_in_submessage is None else fragments_in_submessage[idx]
        # Standard DATA_FRAG octetsToInlineQos is 28 bytes:
        # readerId(4) + writerId(4) + writerSN(8) + fragStart(4) + fragsInSubmsg(2) + fragSize(2) + sampleSize(4)
        body = (
            struct.pack(endian + "HH", 0, 28)
            + template.reader_entity_id
            + template.writer_entity_id
            + _pack_seq_num(seq_num, endian)
            + struct.pack(
                endian + "IHHI",
                frag_start & 0xFFFFFFFF,
                frags_in_sm & 0xFFFF,
                fragment_size & 0xFFFF,
                sample_size & 0xFFFFFFFF,
            )
            + frag_bytes
        )
        if pad_to_4 and (len(body) % 4):
            body += b"\x00" * (4 - (len(body) % 4))
        octets_to_next = len(body) if len(body) <= 0xFFFF else 0
        sm_header = struct.pack(endian + "BBH", SUBMSG_DATA_FRAG, flags, octets_to_next)
        packets.append(template.header + prefix + sm_header + body)
    return packets


# Inline child worker code for isolated namespace execution.
_SUBSCRIBER_WORKER = r"""
import json, math, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import Bool, Float64, String, UInt8MultiArray

MSG_MAP = {
    "String": String,
    "Bool": Bool,
    "Float64": Float64,
    "UInt8MultiArray": UInt8MultiArray,
}

def encode_msg(msg_type, msg):
    if msg_type == "String":
        val = msg.data
        return {"value": val, "length": len(val), "has_nul": ("\x00" in val), "repr": repr(val[:256])}
    if msg_type == "Bool":
        raw = msg.data
        return {"value": bool(raw), "raw_int": int(raw), "repr": repr(raw)}
    if msg_type == "Float64":
        val = float(msg.data)
        return {
            "value": None if (math.isnan(val) or math.isinf(val)) else val,
            "is_nan": math.isnan(val),
            "is_inf": math.isinf(val),
            "repr": repr(val),
        }
    if msg_type == "UInt8MultiArray":
        data = list(msg.data)
        return {"length": len(data), "head_hex": bytes(data[:32]).hex(), "repr": f"bytes[{len(data)}]"}
    return {"repr": repr(msg)}

def main():
    topic = sys.argv[1]
    msg_type = sys.argv[2]
    reliability = sys.argv[3]
    duration = float(sys.argv[4])
    cls = MSG_MAP[msg_type]
    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=16,
        reliability=(ReliabilityPolicy.BEST_EFFORT if reliability == "best_effort" else ReliabilityPolicy.RELIABLE),
    )
    rclpy.init()
    node = Node("r2f_s5_sub", enable_rosout=False, start_parameter_services=False)
    def cb(msg):
        rec = {"event": "rx", "ts": round(time.monotonic(), 4), "msg_type": msg_type, **encode_msg(msg_type, msg)}
        print(json.dumps(rec, ensure_ascii=False), flush=True)
    node.create_subscription(cls, topic, cb, qos)
    print(json.dumps({"event": "ready", "ts": round(time.monotonic(), 4)}), flush=True)
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.05)
    print(json.dumps({"event": "done", "ts": round(time.monotonic(), 4)}), flush=True)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_PUBLISHER_WORKER = r"""
import json, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import Bool, Float64, String, UInt8MultiArray

MSG_MAP = {
    "String": String,
    "Bool": Bool,
    "Float64": Float64,
    "UInt8MultiArray": UInt8MultiArray,
}

def make_msg(msg_type, phase, nonce, idx):
    if msg_type == "String":
        m = String()
        m.data = f"{phase}_{nonce}_{idx}"
        return m
    if msg_type == "Bool":
        m = Bool()
        m.data = (phase == "HEALTH")
        return m
    if msg_type == "Float64":
        m = Float64()
        m.data = 123.5 if phase == "SEED" else (777.25 + float(idx))
        return m
    if msg_type == "UInt8MultiArray":
        m = UInt8MultiArray()
        tag = f"{phase}_{nonce}_{idx}".encode("ascii")
        m.data = list(tag)
        return m
    raise ValueError(msg_type)

def main():
    topic = sys.argv[1]
    msg_type = sys.argv[2]
    reliability = sys.argv[3]
    nonce = sys.argv[4]
    cls = MSG_MAP[msg_type]
    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=16,
        reliability=(ReliabilityPolicy.BEST_EFFORT if reliability == "best_effort" else ReliabilityPolicy.RELIABLE),
    )
    rclpy.init()
    node = Node("r2f_s5_pub", enable_rosout=False, start_parameter_services=False)
    pub = node.create_publisher(cls, topic, qos)
    deadline = time.monotonic() + 3.0
    while pub.get_subscription_count() == 0 and time.monotonic() < deadline:
        rclpy.spin_once(node, timeout_sec=0.05)
    time.sleep(0.12)
    pub.publish(make_msg(msg_type, "SEED", nonce, 0))
    rclpy.spin_once(node, timeout_sec=0.05)
    print(json.dumps({"event": "seed_sent", "matched": pub.get_subscription_count()}), flush=True)
    # Wait for harness signal to send post-mutation healthy probes
    cmd = sys.stdin.readline().strip()
    if cmd == "health":
        for i in range(5):
            pub.publish(make_msg(msg_type, "HEALTH", nonce, i))
            rclpy.spin_once(node, timeout_sec=0.05)
            time.sleep(0.08)
        print(json.dumps({"event": "health_sent", "count": 5}), flush=True)
    time.sleep(0.15)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_NETNS_HARNESS = r"""
import hashlib, json, os, signal, socket, struct, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rtps_wire_carrier import (
    _PUBLISHER_WORKER,
    _SUBSCRIBER_WORKER,
    _signal_name,
    parse_rtps_data_packet,
)
from r2f.modules.s5.mutators import materialize_wire_packets

def main():
    spec = json.loads(Path(sys.argv[2]).read_text())
    result_path = Path(sys.argv[3])

    topic = spec["topic"]
    msg_type = spec["msg_type"]
    reliability = spec["reliability"]
    nonce = spec["nonce"]
    sub_duration = float(spec.get("sub_duration_sec", 3.6))
    mutation_spec = spec["mutation_spec"]

    captured = []
    stop_sniff = threading.Event()
    sniff_error = []

    def sniff_loop():
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.bind(("lo", 0))
            sock.settimeout(0.05)
        except OSError as exc:
            sniff_error.append(f"{type(exc).__name__}: {exc}")
            return
        try:
            while not stop_sniff.is_set():
                try:
                    frame = sock.recv(65535)
                except socket.timeout:
                    continue
                if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != 0x0800:
                    continue
                ihl = (frame[14] & 0x0F) * 4
                if frame[14 + 9] != 17:
                    continue
                uo = 14 + ihl
                if uo + 8 > len(frame):
                    continue
                sp, dp, ulen, _ = struct.unpack("!HHHH", frame[uo : uo + 8])
                pay = frame[uo + 8 : uo + ulen]
                tpl = parse_rtps_data_packet(pay, src_port=sp, dst_port=dp, require_user_writer=True)
                if tpl is not None:
                    captured.append(tpl)
        finally:
            sock.close()

    sniffer = threading.Thread(target=sniff_loop, daemon=True)
    sniffer.start()

    p_sub = subprocess.Popen(
        [sys.executable, "-c", _SUBSCRIBER_WORKER, topic, msg_type, reliability, str(sub_duration)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p_pub = subprocess.Popen(
        [sys.executable, "-c", _PUBLISHER_WORKER, topic, msg_type, reliability, nonce],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    sub_lines = []
    def read_sub():
        assert p_sub.stdout is not None
        for line in p_sub.stdout:
            sub_lines.append((time.monotonic(), line.strip()))
    sub_reader = threading.Thread(target=read_sub, daemon=True)
    sub_reader.start()

    seed_info = {}
    t_seed_deadline = time.monotonic() + 3.5
    if p_pub.stdout is not None:
        raw_line = p_pub.stdout.readline()
        if raw_line.strip():
            try:
                seed_info = json.loads(raw_line)
            except json.JSONDecodeError:
                seed_info = {"raw": raw_line.strip()}

    if not seed_info or seed_info.get("event") != "seed_sent":
        stop_sniff.set()
        sniffer.join(timeout=1.0)
        captured.clear()
    else:
        # Wait briefly for captured user DATA packet and subscriber seed receipt
        wait_end = time.monotonic() + 0.8
        while (not captured or not any('"event": "rx"' in ln for _, ln in sub_lines)) and time.monotonic() < wait_end:
            time.sleep(0.03)
        stop_sniff.set()
        sniffer.join(timeout=1.0)

    template = captured[-1] if captured else None
    injected_records = []
    inject_ts = None
    inject_error = None

    if template is not None:
        try:
            packets = materialize_wire_packets(template, mutation_spec)
            inject_ts = time.monotonic()
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for idx, pkt_info in enumerate(packets):
                    raw_pkt = pkt_info["bytes"]
                    udp.sendto(raw_pkt, ("127.0.0.1", template.dst_port))
                    injected_records.append({
                        "index": idx,
                        "submessage_kind": pkt_info["submessage_kind"],
                        "seq_num": pkt_info["seq_num"],
                        "size": len(raw_pkt),
                        "raw_hex": raw_pkt.hex(),
                        "raw_sha256": hashlib.sha256(raw_pkt).hexdigest(),
                    })
                    delay_ms = float(pkt_info.get("delay_ms", 0.0))
                    if delay_ms > 0:
                        time.sleep(delay_ms / 1000.0)
            finally:
                udp.close()
        except Exception as exc:
            inject_error = f"{type(exc).__name__}: {exc}"

    # Pause to let subscriber process mutated packet(s) before health probes
    time.sleep(0.45)
    health_ts = time.monotonic()
    if p_pub.stdin is not None and p_pub.poll() is None:
        try:
            p_pub.stdin.write("health\n")
            p_pub.stdin.flush()
        except OSError:
            pass

    sub_timed_out = False
    try:
        p_sub.wait(timeout=sub_duration + 3.0)
    except subprocess.TimeoutExpired:
        sub_timed_out = True
        p_sub.kill()
        p_sub.wait(timeout=2.0)

    try:
        p_pub.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        p_pub.kill()
        p_pub.wait(timeout=2.0)

    sub_reader.join(timeout=1.0)
    sub_stderr = p_sub.stderr.read() if p_sub.stderr is not None else ""
    pub_stderr = p_pub.stderr.read() if p_pub.stderr is not None else ""

    rx_events = []
    for ts, line in sub_lines:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if parsed.get("event") == "rx":
            if inject_ts is None or ts < inject_ts:
                phase = "seed"
            elif ts < health_ts:
                phase = "post_inject"
            else:
                phase = "health_window"
            parsed["phase"] = phase
            rx_events.append(parsed)

    payload = {
        "schema": "r2f.s5-wire-raw/v1",
        "topic": topic,
        "msg_type": msg_type,
        "reliability": reliability,
        "nonce": nonce,
        "rmw": os.environ.get("RMW_IMPLEMENTATION"),
        "domain_id": int(os.environ.get("ROS_DOMAIN_ID", "0")),
        "sniff_error": sniff_error[0] if sniff_error else None,
        "inject_error": inject_error,
        "seed_info": seed_info,
        "template_captured": template is not None,
        "template": template.to_summary() if template is not None else None,
        "injected_packets": injected_records,
        "rx_events": rx_events,
        "subscriber_exit": {
            "returncode": p_sub.returncode,
            "signal_name": _signal_name(p_sub.returncode),
            "timed_out": sub_timed_out,
            "stderr_tail": sub_stderr[-1000:],
        },
        "publisher_exit": {
            "returncode": p_pub.returncode,
            "stderr_tail": pub_stderr[-500:],
        },
    }
    result_path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()
"""


class RtpsWireCarrier:
    """Carrier implementation (`accepts` / `apply`) for S5 wire RTPS/CDR fuzzing."""

    carrier_id = "rtps_wire_loopback"

    def accepts(self, scenario) -> bool:
        target_id = getattr(scenario, "target_id", "")
        return isinstance(target_id, str) and target_id.startswith("wire.")

    def apply(
        self,
        scenario,
        prepared: Mapping[str, Any],
        *,
        execution: Mapping[str, Any],
    ) -> dict[str, Any]:
        output_dir = Path(execution["output_dir"]).resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        rmw = str(execution["rmw"])
        domain_id = int(execution["domain_id"])
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        sub_duration = float(execution.get("sub_duration_sec", 3.6))

        msg_type = str(prepared["msg_type"])
        if msg_type not in SUPPORTED_MSG_TYPES:
            raise ValueError(f"unsupported S5 msg_type: {msg_type}")
        reliability = str(prepared.get("reliability", "reliable"))
        nonce = str(prepared["nonce"])
        topic = str(prepared.get("topic", f"/r2f_s5_{nonce}"))

        src_root = str(Path(__file__).resolve().parents[2])
        spec_payload = {
            "topic": topic,
            "msg_type": msg_type,
            "reliability": reliability,
            "nonce": nonce,
            "sub_duration_sec": sub_duration,
            "mutation_spec": dict(prepared["mutation_spec"]),
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s5_") as tmpdir:
            tmp = Path(tmpdir)
            spec_path = tmp / "spec.json"
            result_path = tmp / "result.json"
            harness_path = tmp / "harness.py"
            fastdds_xml = tmp / "fastdds_udpv4.xml"

            spec_path.write_text(json.dumps(spec_payload, indent=2, sort_keys=True) + "\n")
            harness_path.write_text(_NETNS_HARNESS)
            fastdds_xml.write_text(_FASTDDS_UDPV4_XML)

            env = dict(os.environ)
            env["RMW_IMPLEMENTATION"] = rmw
            env["ROS_DOMAIN_ID"] = str(domain_id)
            if rmw == "rmw_fastrtps_cpp":
                env["FASTDDS_DEFAULT_PROFILES_FILE"] = str(fastdds_xml)
                env["FASTRTPS_DEFAULT_PROFILES_FILE"] = str(fastdds_xml)
            else:
                env.pop("FASTDDS_DEFAULT_PROFILES_FILE", None)
                env.pop("FASTRTPS_DEFAULT_PROFILES_FILE", None)

            bash_cmd = (
                "ip link set lo up && "
                f"source {ros_setup} && "
                f"{sys.executable} {harness_path} {src_root} {spec_path} {result_path}"
            )
            started = time.monotonic()
            proc = subprocess.run(
                ["unshare", "-Urn", "bash", "-c", bash_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=max(15.0, sub_duration + 12.0),
                check=False,
            )
            elapsed = round(time.monotonic() - started, 4)

            if result_path.exists():
                raw_data = json.loads(result_path.read_text())
            else:
                raw_data = {
                    "schema": "r2f.s5-wire-raw/v1",
                    "topic": topic,
                    "msg_type": msg_type,
                    "reliability": reliability,
                    "nonce": nonce,
                    "rmw": rmw,
                    "domain_id": domain_id,
                    "template_captured": False,
                    "template": None,
                    "injected_packets": [],
                    "rx_events": [],
                    "subscriber_exit": {
                        "returncode": proc.returncode,
                        "signal_name": _signal_name(proc.returncode),
                        "timed_out": False,
                        "stderr_tail": proc.stderr[-1000:],
                    },
                    "harness_error": f"harness_rc={proc.returncode}: {proc.stderr[-500:]}",
                }

        raw_data["elapsed_sec"] = elapsed
        raw_data["operator_id"] = prepared["operator_id"]
        raw_data["family"] = prepared["family"]
        raw_data["expect_invalid"] = bool(prepared.get("expect_invalid", True))
        raw_data["target_id"] = getattr(scenario, "target_id", "wire.cdr_payload_bounds.fuzz_v1")

        raw_path = output_dir / "raw.jsonl"
        raw_bytes = (json.dumps(raw_data, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)

        return {
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
            "raw": raw_data,
        }
