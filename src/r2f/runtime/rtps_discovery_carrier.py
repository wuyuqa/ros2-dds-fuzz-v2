"""Isolated loopback SPDP/SEDP discovery conformance & ROS graph carrier for S1.

Strictly scoped to local sandboxed QA inside ``unshare -Urn`` loopback (with
``ip link set lo multicast on``):
- Spawns a local ROS 2 observer node and a baseline peer publisher.
- Captures authentic SPDP ``DATA(p)`` (0x000100c2) and SEDP ``DATA(w)``
  (0x000003c2) templates over ``lo``, extracting the observer's GuidPrefix,
  SPDP port, and metatraffic unicast port.
- Dispatches structured SPDP/SEDP protocol test sequences, records ROS 2
  discovery graph snapshots (pre, mid, post-dispose/expiry), samples
  ``/proc/<pid>`` RSS/FD/CPU side-channels, and verifies baseline health probes.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .rtps_wire_carrier import (
    ENCAP_PL_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_INLINE_QOS,
    FLAG_KEY_PRESENT,
    RTPS_MAGIC,
    SUBMSG_DATA,
    SUBMSG_HEARTBEAT,
    SUBMSG_INFO_DST,
    _FASTDDS_UDPV4_XML,
    _pack_seq_num,
    _signal_name,
)

# Standard RTPS builtin discovery entity IDs
ENTITY_UNKNOWN = b"\x00\x00\x00\x00"
ENTITY_PARTICIPANT = b"\x00\x00\x01\xc1"
ENTITY_SPDP_WRITER = b"\x00\x01\x00\xc2"
ENTITY_SPDP_READER = b"\x00\x01\x00\xc7"
ENTITY_SEDP_PUB_WRITER = b"\x00\x00\x03\xc2"
ENTITY_SEDP_PUB_READER = b"\x00\x00\x03\xc7"
ENTITY_SEDP_SUB_WRITER = b"\x00\x00\x04\xc2"
ENTITY_SEDP_SUB_READER = b"\x00\x00\x04\xc7"

# Standard RTPS ParameterList PIDs (DDSI-RTPS v2.3)
PID_PAD = 0x0000
PID_SENTINEL = 0x0001
PID_PARTICIPANT_LEASE_DURATION = 0x0002
PID_TOPIC_NAME = 0x0005
PID_TYPE_NAME = 0x0007
PID_PROTOCOL_VERSION = 0x0015
PID_VENDORID = 0x0016
PID_RELIABILITY = 0x001A
PID_LIVELINESS = 0x001B
PID_DURABILITY = 0x001D
PID_OWNERSHIP = 0x001F
PID_USER_DATA = 0x002C
PID_DEFAULT_UNICAST_LOCATOR = 0x0031
PID_METATRAFFIC_UNICAST_LOCATOR = 0x0032
PID_CONTENT_FILTER_PROPERTY = 0x0035
PID_PARTICIPANT_GUID = 0x0050
PID_BUILTIN_ENDPOINT_SET = 0x0058
PID_PROPERTY_LIST = 0x0059
PID_ENDPOINT_GUID = 0x005A
PID_ENTITY_NAME = 0x0062
PID_KEY_HASH = 0x0070
PID_STATUS_INFO = 0x0071


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cdr_string_param(text: bytes, *, add_nul: bool = True) -> bytes:
    """Encode a CDR string value suitable for ParameterList entries (4B len + padded body)."""
    raw = (text + b"\x00") if (add_nul and not text.endswith(b"\x00")) else text
    buf = struct.pack("<I", len(raw)) + raw
    if len(buf) % 4:
        buf += b"\x00" * (4 - (len(buf) % 4))
    return buf


def parse_parameter_list(pl_bytes: bytes, *, endian: str = "<") -> list[tuple[int, bytes]]:
    """Parse a PL_CDR body (after 4-byte encapsulation header) into [(pid, raw_value), ...]."""
    items: list[tuple[int, bytes]] = []
    offset = 0
    while offset + 4 <= len(pl_bytes):
        pid, plen = struct.unpack(endian + "HH", pl_bytes[offset : offset + 4])
        offset += 4
        if pid == PID_SENTINEL:
            break
        val = pl_bytes[offset : min(len(pl_bytes), offset + plen)]
        items.append((pid, val))
        offset += plen
    return items


def encode_parameter_list(
    params: list[tuple[int, bytes]],
    *,
    endian: str = "<",
    include_sentinel: bool = True,
    pad_values: bool = True,
    declared_len_overrides: Mapping[int, int] | None = None,
) -> bytes:
    """Encode [(pid, value), ...] into a PL_CDR body."""
    chunks: list[bytes] = []
    for idx, (pid, val) in enumerate(params):
        body = val
        if pad_values and (len(body) % 4):
            body = body + (b"\x00" * (4 - (len(body) % 4)))
        if declared_len_overrides and idx in declared_len_overrides:
            plen = declared_len_overrides[idx] & 0xFFFF
        else:
            plen = len(body) & 0xFFFF
        chunks.append(struct.pack(endian + "HH", pid & 0xFFFF, plen) + body)
    if include_sentinel:
        chunks.append(struct.pack(endian + "HH", PID_SENTINEL, 0))
    return b"".join(chunks)


def extract_metatraffic_unicast_port(params: list[tuple[int, bytes]], default_port: int) -> int:
    """Extract UDPv4 port from PID_METATRAFFIC_UNICAST_LOCATOR (kind(4) + port(4) + addr(16))."""
    for pid, val in params:
        if pid == PID_METATRAFFIC_UNICAST_LOCATOR and len(val) >= 24:
            kind, port = struct.unpack("<iI", val[:8])
            if kind in (1, 2) and 1024 <= port <= 65535:
                return int(port)
    return default_port


@dataclass(frozen=True)
class RtpsBuiltinDataTemplate:
    """Parsed authentic SPDP or SEDP builtin DATA packet captured from loopback."""

    raw_packet: bytes
    src_port: int
    dst_port: int
    header: bytes
    guid_prefix: bytes
    reader_entity_id: bytes
    writer_entity_id: bytes
    writer_seq_num: int
    data_flags: int
    encapsulation_kind: bytes
    encapsulation_options: bytes
    pl_body: bytes

    @property
    def parameters(self) -> list[tuple[int, bytes]]:
        endian = "<" if (self.data_flags & FLAG_ENDIAN_LE) else ">"
        return parse_parameter_list(self.pl_body, endian=endian)

    def to_summary(self) -> dict[str, Any]:
        return {
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "guid_prefix": self.guid_prefix.hex(),
            "reader_entity_id": self.reader_entity_id.hex(),
            "writer_entity_id": self.writer_entity_id.hex(),
            "writer_seq_num": self.writer_seq_num,
            "encapsulation_kind": self.encapsulation_kind.hex(),
            "param_count": len(self.parameters),
            "raw_len": len(self.raw_packet),
            "raw_sha256": _sha256_bytes(self.raw_packet),
        }


def parse_rtps_builtin_packet(
    packet: bytes,
    *,
    src_port: int = 0,
    dst_port: int = 0,
    wanted_writers: tuple[bytes, ...] = (
        ENTITY_SPDP_WRITER,
        ENTITY_SEDP_PUB_WRITER,
        ENTITY_SEDP_SUB_WRITER,
    ),
) -> RtpsBuiltinDataTemplate | None:
    """Extract an SPDP or SEDP builtin DATA submessage from an RTPS UDP datagram."""
    if len(packet) < 24 or not packet.startswith(RTPS_MAGIC):
        return None
    header = packet[:20]
    guid_prefix = packet[8:20]
    offset = 20
    while offset + 4 <= len(packet):
        sm_id, flags, raw_otn = struct.unpack("<BBH", packet[offset : offset + 4])
        le = bool(flags & FLAG_ENDIAN_LE)
        endian = "<" if le else ">"
        otn = raw_otn if le else struct.unpack(">H", packet[offset + 2 : offset + 4])[0]
        sm_end = len(packet) if otn == 0 else offset + 4 + otn
        if sm_end > len(packet):
            return None

        if sm_id == SUBMSG_DATA:
            body = packet[offset + 4 : sm_end]
            if len(body) >= 20:
                _, oct_iqos = struct.unpack(endian + "HH", body[:4])
                reader_eid = body[4:8]
                writer_eid = body[8:12]
                if writer_eid in wanted_writers:
                    sn_hi, sn_lo = struct.unpack(endian + "iI", body[12:20])
                    cursor = 4 + oct_iqos
                    if cursor < 20 or cursor > len(body):
                        cursor = 20
                    if flags & FLAG_INLINE_QOS:
                        while cursor + 4 <= len(body):
                            pid, plen = struct.unpack(endian + "HH", body[cursor : cursor + 4])
                            cursor += 4
                            if pid == PID_SENTINEL:
                                break
                            cursor += plen
                    ser = body[cursor:]
                    ek = ser[:2] if len(ser) >= 2 else ENCAP_PL_CDR_LE
                    eo = ser[2:4] if len(ser) >= 4 else b"\x00\x00"
                    pl = ser[4:] if len(ser) >= 4 else b""
                    return RtpsBuiltinDataTemplate(
                        raw_packet=packet,
                        src_port=src_port,
                        dst_port=dst_port,
                        header=header,
                        guid_prefix=guid_prefix,
                        reader_entity_id=reader_eid,
                        writer_entity_id=writer_eid,
                        writer_seq_num=(sn_hi << 32) | sn_lo,
                        data_flags=flags,
                        encapsulation_kind=ek,
                        encapsulation_options=eo,
                        pl_body=pl,
                    )
        if otn == 0:
            break
        offset = sm_end
    return None


def build_rtps_builtin_data_packet(
    *,
    protocol_header_prefix: bytes,
    sender_guid_prefix: bytes,
    dest_guid_prefix: bytes | None,
    reader_entity_id: bytes,
    writer_entity_id: bytes,
    seq_num: int,
    pl_body: bytes,
    encapsulation_kind: bytes = ENCAP_PL_CDR_LE,
    encapsulation_options: bytes = b"\x00\x00",
    data_flags: int | None = None,
    inline_qos: bytes = b"",
    append_heartbeat: bool = False,
    heartbeat_count: int = 1,
    pad_to_4: bool = True,
) -> bytes:
    """Build an authentic SPDP or SEDP RTPS UDP packet with optional INFO_DST and HEARTBEAT."""
    hdr = protocol_header_prefix[:8] + sender_guid_prefix[:12]
    prefix_sm = b""
    if dest_guid_prefix is not None:
        prefix_sm = struct.pack("<BBH", SUBMSG_INFO_DST, FLAG_ENDIAN_LE, 12) + dest_guid_prefix[:12]

    fl = (
        (FLAG_ENDIAN_LE | FLAG_DATA_PRESENT | (FLAG_INLINE_QOS if inline_qos else 0))
        if data_flags is None
        else (data_flags & 0xFF)
    )
    endian = "<" if (fl & FLAG_ENDIAN_LE) else ">"
    has_payload = bool(fl & (FLAG_DATA_PRESENT | FLAG_KEY_PRESENT))
    serialized = (encapsulation_kind + encapsulation_options + pl_body) if has_payload else b""

    body = (
        struct.pack(endian + "HH", 0, 16)
        + reader_entity_id
        + writer_entity_id
        + _pack_seq_num(seq_num, endian)
        + inline_qos
        + serialized
    )
    if pad_to_4 and (len(body) % 4):
        body += b"\x00" * (4 - (len(body) % 4))
    data_sm = struct.pack(endian + "BBH", SUBMSG_DATA, fl, len(body) if len(body) <= 0xFFFF else 0) + body

    pre_hb_sm = b""
    post_hb_sm = b""
    if append_heartbeat:
        hb_body_pre = (
            reader_entity_id
            + writer_entity_id
            + _pack_seq_num(1, "<")
            + _pack_seq_num(max(1, seq_num), "<")
            + struct.pack("<i", int(heartbeat_count))
        )
        pre_hb_sm = struct.pack("<BBH", SUBMSG_HEARTBEAT, FLAG_ENDIAN_LE, len(hb_body_pre)) + hb_body_pre
        hb_body_post = (
            reader_entity_id
            + writer_entity_id
            + _pack_seq_num(1, "<")
            + _pack_seq_num(max(1, seq_num), "<")
            + struct.pack("<i", int(heartbeat_count) + 1)
        )
        post_hb_sm = struct.pack("<BBH", SUBMSG_HEARTBEAT, FLAG_ENDIAN_LE, len(hb_body_post)) + hb_body_post

    return hdr + prefix_sm + pre_hb_sm + data_sm + post_hb_sm


_S1_OBSERVER_WORKER = r"""
import json, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import String, Int32

def snapshot_graph(node, base_topic, synth_topic):
    snap = {"ts": round(time.monotonic(), 4), "graph_error": None, "topic_query_errors": []}
    try:
        topics = node.get_topic_names_and_types()
        nodes = node.get_node_names_and_namespaces()
        base_pubs = len(node.get_publishers_info_by_topic(base_topic))
        base_subs = len(node.get_subscriptions_info_by_topic(base_topic))
        synth_infos = node.get_publishers_info_by_topic(synth_topic)
        synth_sub_infos = node.get_subscriptions_info_by_topic(synth_topic)
        synth_count_pub = node.count_publishers(synth_topic)
        snap["topic_count"] = len(topics)
        snap["topics"] = [[t, list(tys)] for t, tys in topics[:32]]
        snap["node_count"] = len(nodes)
        snap["nodes"] = [[n, ns] for n, ns in nodes[:32]]
        snap["base_pub_count"] = base_pubs
        snap["base_sub_count"] = base_subs
        snap["synth_topic_visible"] = any(t == synth_topic for t, _ in topics)
        snap["synth_pub_count"] = max(len(synth_infos), int(synth_count_pub))
        snap["synth_sub_count"] = len(synth_sub_infos)
        snap["synth_pub_types"] = [str(i.topic_type) for i in synth_infos[:8]]
        for t_name, _ in topics[:32]:
            try:
                p_infos = node.get_publishers_info_by_topic(t_name)
                for pi in p_infos[:4]:
                    _ = (str(pi.node_name), str(pi.node_namespace), str(pi.topic_type))
            except Exception as q_exc:
                snap["topic_query_errors"].append(f"{t_name!r}: {type(q_exc).__name__}: {q_exc}")
    except Exception as exc:
        snap["graph_error"] = f"{type(exc).__name__}: {exc}"
    return snap

def main():
    cfg = json.loads(sys.argv[1])
    base_topic = cfg["base_topic"]
    synth_topic = cfg["synth_topic"]
    namespace = cfg.get("namespace", "/")
    qos = QoSProfile(history=HistoryPolicy.KEEP_LAST, depth=16, reliability=ReliabilityPolicy.RELIABLE)

    rclpy.init()
    node = Node("r2f_s1_obs", namespace=namespace, enable_rosout=False, start_parameter_services=False)

    def cb(msg):
        print(json.dumps({"event": "rx", "ts": round(time.monotonic(), 4), "value": msg.data[:256]}), flush=True)

    cft_expr = cfg.get("api_cft_expression")
    cft_params = cfg.get("api_cft_parameters") or []
    api_cft_error = None
    if cft_expr:
        try:
            from rclpy.subscription_content_filter_options import ContentFilterOptions
            node.create_subscription(
                String,
                base_topic,
                cb,
                qos,
                content_filter_options=ContentFilterOptions(filter_expression=cft_expr, expression_parameters=cft_params),
            )
        except Exception as exc:
            api_cft_error = f"{type(exc).__name__}: {exc}"
            node.create_subscription(String, base_topic, cb, qos)
    else:
        node.create_subscription(String, base_topic, cb, qos)

    # Optional mismatched-type & relative-namespace subscriptions for S1.B4 boundary verification
    if cfg.get("enable_type_mismatch_sub"):
        node.create_subscription(Int32, cfg["mismatch_topic"], lambda m: print(json.dumps({"event": "mismatch_rx", "val": int(m.data)}), flush=True), qos)
        node.create_subscription(String, "rel_ns_scoped_topic", lambda m: print(json.dumps({"event": "mismatch_rx", "val": str(m.data)}), flush=True), qos)

    # Optional secondary participant for S1.B3 cross-participant scoped lookup verification
    extra_node = None
    if cfg.get("enable_second_participant"):
        extra_node = Node("r2f_s1_obs_aux", namespace="/r2f_aux_ns", enable_rosout=False, start_parameter_services=False)
        extra_node.create_subscription(String, "scoped_subtopic", lambda m: None, qos)

    print(json.dumps({"event": "ready", "api_cft_error": api_cft_error}), flush=True)

    for raw_cmd in sys.stdin:
        cmd = raw_cmd.strip()
        if cmd.startswith("spin "):
            dur = float(cmd.split(" ", 1)[1])
            end_t = time.monotonic() + dur
            while time.monotonic() < end_t:
                rclpy.spin_once(node, timeout_sec=0.03)
                if extra_node is not None:
                    rclpy.spin_once(extra_node, timeout_sec=0.01)
            print(json.dumps({"event": "spin_done"}), flush=True)
        elif cmd.startswith("snap "):
            phase = cmd.split(" ", 1)[1]
            for _ in range(3):
                rclpy.spin_once(node, timeout_sec=0.02)
                if extra_node is not None:
                    rclpy.spin_once(extra_node, timeout_sec=0.01)
            s = snapshot_graph(node, base_topic, synth_topic)
            if extra_node is not None:
                s["aux_topics"] = [t for t, _ in extra_node.get_topic_names_and_types()]
            print(json.dumps({"event": "snap", "phase": phase, "snapshot": s}), flush=True)
        elif cmd == "quit":
            break

    if extra_node is not None:
        extra_node.destroy_node()
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_S1_PEER_WORKER = r"""
import json, sys, time
import rclpy
from rclpy.node import Node
from rclpy.qos import QoSProfile, ReliabilityPolicy, HistoryPolicy
from std_msgs.msg import String

def main():
    cfg = json.loads(sys.argv[1])
    base_topic = cfg["base_topic"]
    nonce = cfg["nonce"]
    qos = QoSProfile(history=HistoryPolicy.KEEP_LAST, depth=16, reliability=ReliabilityPolicy.RELIABLE)

    rclpy.init()
    node = Node("r2f_s1_peer", enable_rosout=False, start_parameter_services=False)
    pub = node.create_publisher(String, base_topic, qos)

    mismatch_pub = None
    ns_cross_pub = None
    if cfg.get("enable_type_mismatch_sub"):
        # Same topic name with incompatible String vs Int32 type, plus root-namespace topic vs scoped relative topic
        mismatch_pub = node.create_publisher(String, cfg["mismatch_topic"], qos)
        ns_cross_pub = node.create_publisher(String, "/rel_ns_scoped_topic", qos)

    end_w = time.monotonic() + 3.5
    while pub.get_subscription_count() == 0 and time.monotonic() < end_w:
        rclpy.spin_once(node, timeout_sec=0.04)
    time.sleep(0.14)

    m = String()
    m.data = f"SEED_{nonce}_0"
    pub.publish(m)
    if mismatch_pub is not None:
        mm = String()
        mm.data = "MISMATCH_STR"
        mismatch_pub.publish(mm)
    if ns_cross_pub is not None:
        nm = String()
        nm.data = "WRONG_NS_STR"
        ns_cross_pub.publish(nm)
    rclpy.spin_once(node, timeout_sec=0.04)
    print(json.dumps({
        "event": "seed_sent",
        "matched": pub.get_subscription_count(),
        "mismatch_matched": (
            (mismatch_pub.get_subscription_count() if mismatch_pub else 0)
            + (ns_cross_pub.get_subscription_count() if ns_cross_pub else 0)
        ),
    }), flush=True)

    for raw_cmd in sys.stdin:
        cmd = raw_cmd.strip()
        if cmd == "health":
            for i in range(5):
                hm = String()
                hm.data = f"HEALTH_{nonce}_{i}"
                pub.publish(hm)
                rclpy.spin_once(node, timeout_sec=0.04)
                time.sleep(0.06)
            print(json.dumps({"event": "health_sent", "count": 5}), flush=True)
        elif cmd == "quit":
            break

    time.sleep(0.1)
    node.destroy_node()
    rclpy.shutdown()

if __name__ == "__main__":
    main()
"""

_S1_NETNS_HARNESS = r"""
import hashlib, json, os, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rtps_discovery_carrier import (
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_WRITER,
    _S1_OBSERVER_WORKER,
    _S1_PEER_WORKER,
    extract_metatraffic_unicast_port,
    parse_rtps_builtin_packet,
)
from r2f.runtime.rtps_wire_carrier import _signal_name
from r2f.modules.s1.discovery_fuzz import materialize_s1_discovery_packets

def sample_proc(pid):
    if pid is None:
        return None
    status_path = Path(f"/proc/{pid}/status")
    if not status_path.exists():
        return None
    out = {}
    try:
        for line in status_path.read_text().splitlines():
            if line.startswith(("VmRSS:", "VmSize:", "Threads:")):
                k, v = line.split(":", 1)
                parts = v.strip().split()
                if parts and parts[0].isdigit():
                    out[k] = int(parts[0])
        fd_dir = Path(f"/proc/{pid}/fd")
        if fd_dir.exists():
            out["fd_count"] = len(list(fd_dir.iterdir()))
        stat_text = Path(f"/proc/{pid}/stat").read_text()
        rp = stat_text.rfind(")")
        if rp > 0:
            fields = stat_text[rp + 2:].split()
            if len(fields) > 13:
                out["cpu_ticks"] = int(fields[11]) + int(fields[12])
    except OSError:
        return None
    return out

def _env_for_rmw(base_env, rmw, fastdds_xml_path, malloc_perturb=None):
    env = dict(base_env)
    env["RMW_IMPLEMENTATION"] = rmw
    if rmw == "rmw_fastrtps_cpp":
        env["FASTDDS_DEFAULT_PROFILES_FILE"] = fastdds_xml_path
        env["FASTRTPS_DEFAULT_PROFILES_FILE"] = fastdds_xml_path
    else:
        env.pop("FASTDDS_DEFAULT_PROFILES_FILE", None)
        env.pop("FASTRTPS_DEFAULT_PROFILES_FILE", None)
    if malloc_perturb is not None and str(malloc_perturb) != "":
        env["MALLOC_PERTURB_"] = str(malloc_perturb)
    return env

def main():
    spec = json.loads(Path(sys.argv[2]).read_text())
    result_path = Path(sys.argv[3])
    fastdds_xml = sys.argv[4]

    sub_rmw = spec["rmw"]
    peer_rmw = spec.get("peer_rmw") or sub_rmw
    dom = int(os.environ.get("ROS_DOMAIN_ID", "0"))
    malloc_perturb = spec.get("malloc_perturb")
    mutation_spec = spec["mutation_spec"]
    post_dispose_wait = float(spec.get("post_dispose_wait_sec", 0.35))

    spdp_list = []
    sedp_pub_list = []
    sedp_sub_list = []
    sniff_lock = threading.Lock()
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
                if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != 0x0800 or frame[23] != 17:
                    continue
                uo = 14 + (frame[14] & 0x0F) * 4
                if uo + 8 > len(frame):
                    continue
                sp, dp, ulen, _ = struct.unpack("!HHHH", frame[uo : uo + 8])
                pay = frame[uo + 8 : uo + ulen]
                tpl = parse_rtps_builtin_packet(pay, src_port=sp, dst_port=dp)
                if tpl is not None:
                    with sniff_lock:
                        if tpl.writer_entity_id == ENTITY_SPDP_WRITER:
                            spdp_list.append(tpl)
                        elif tpl.writer_entity_id == ENTITY_SEDP_PUB_WRITER:
                            sedp_pub_list.append(tpl)
                        elif tpl.writer_entity_id == ENTITY_SEDP_SUB_WRITER:
                            sedp_sub_list.append(tpl)
        finally:
            sock.close()

    sniffer = threading.Thread(target=sniff_loop, daemon=True)
    sniffer.start()

    cfg_str = json.dumps(spec)
    obs_err_f = tempfile.TemporaryFile(mode="w+b")
    peer_err_f = tempfile.TemporaryFile(mode="w+b")
    p_obs = subprocess.Popen(
        [sys.executable, "-c", _S1_OBSERVER_WORKER, cfg_str],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=obs_err_f, text=True,
        env=_env_for_rmw(os.environ, sub_rmw, fastdds_xml, malloc_perturb=malloc_perturb),
    )

    obs_events = []
    obs_lock = threading.Lock()
    def _read_obs():
        assert p_obs.stdout is not None
        for ln in p_obs.stdout:
            try:
                obj = json.loads(ln.strip())
            except json.JSONDecodeError:
                continue
            with obs_lock:
                obs_events.append(obj)
    t_obs = threading.Thread(target=_read_obs, daemon=True)
    t_obs.start()

    # Wait briefly for observer's own SPDP packet first so we unambiguously identify obs_guid_prefix!
    end_obs_spdp = time.monotonic() + 1.2
    obs_spdp_tpl = None
    while time.monotonic() < end_obs_spdp:
        with sniff_lock:
            if spdp_list:
                obs_spdp_tpl = spdp_list[0]
                break
        time.sleep(0.03)

    p_peer = subprocess.Popen(
        [sys.executable, "-c", _S1_PEER_WORKER, cfg_str],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=peer_err_f, text=True,
        env=_env_for_rmw(os.environ, peer_rmw, fastdds_xml, malloc_perturb=None),
    )

    seed_info = {}
    if p_peer.stdout is not None:
        sline = p_peer.stdout.readline().strip()
        if sline:
            try:
                seed_info = json.loads(sline)
            except json.JSONDecodeError:
                pass

    def _obs_cmd(cmd_text, wait_event, timeout_s=1.8):
        if p_obs.stdin is None or p_obs.poll() is not None:
            return False
        with obs_lock:
            start_n = len(obs_events)
        try:
            p_obs.stdin.write(cmd_text + "\n")
            p_obs.stdin.flush()
        except OSError:
            return False
        end_t = time.monotonic() + timeout_s
        while time.monotonic() < end_t:
            if p_obs.poll() is not None:
                return False
            with obs_lock:
                recent = obs_events[start_n:]
            if any(e.get("event") == wait_event for e in recent):
                return True
            time.sleep(0.02)
        return False

    _obs_cmd("spin 0.35", "spin_done")
    _obs_cmd("snap pre", "snap")
    stop_sniff.set()
    sniffer.join(timeout=1.0)

    with sniff_lock:
        if obs_spdp_tpl is None and spdp_list:
            obs_spdp_tpl = spdp_list[0]
        peer_spdp_tpl = next(
            (t for t in reversed(spdp_list) if obs_spdp_tpl is None or t.guid_prefix != obs_spdp_tpl.guid_prefix),
            obs_spdp_tpl,
        )
        peer_sedp_tpl = next(
            (t for t in reversed(sedp_pub_list) if (obs_spdp_tpl is None or t.guid_prefix != obs_spdp_tpl.guid_prefix)),
            (sedp_pub_list[-1] if sedp_pub_list else None),
        )

    spdp_mcast_port = 7400 + 250 * dom
    default_meta_uc = 7410 + 250 * dom
    obs_meta_uc_port = (
        extract_metatraffic_unicast_port(obs_spdp_tpl.parameters, default_meta_uc)
        if obs_spdp_tpl is not None
        else default_meta_uc
    )

    proc_pre = sample_proc(p_obs.pid)
    injected_records = []
    inject_error = None

    if obs_spdp_tpl is not None and peer_spdp_tpl is not None and spec.get("mode", "wire_discovery") == "wire_discovery":
        try:
            packets = materialize_s1_discovery_packets(
                obs_spdp=obs_spdp_tpl,
                peer_spdp=peer_spdp_tpl,
                peer_sedp=peer_sedp_tpl,
                synth_topic=spec["synth_topic"],
                mutation_spec=mutation_spec,
            )
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for idx, pkt_info in enumerate(packets):
                    phase_tag = pkt_info.get("phase", "inject")
                    if phase_tag == "mid_snap_barrier":
                        _obs_cmd("spin 0.28", "spin_done")
                        _obs_cmd("snap mid", "snap")
                        continue
                    raw_pkt = pkt_info["bytes"]
                    target_port = spdp_mcast_port if pkt_info.get("port_kind") == "spdp" else obs_meta_uc_port
                    udp.sendto(raw_pkt, ("127.0.0.1", target_port))
                    # For SPDP packets, also send directly to observer's metatraffic unicast port to guarantee delivery
                    if pkt_info.get("port_kind") == "spdp" and obs_meta_uc_port != spdp_mcast_port:
                        udp.sendto(raw_pkt, ("127.0.0.1", obs_meta_uc_port))
                    keep_hex = (len(packets) <= 20) or (idx < 6) or (idx >= len(packets) - 2)
                    rec = {
                        "index": len(injected_records),
                        "kind": pkt_info.get("kind", "SPDP"),
                        "port": target_port,
                        "size": len(raw_pkt),
                        "raw_sha256": hashlib.sha256(raw_pkt).hexdigest(),
                    }
                    if keep_hex:
                        rec["raw_hex"] = raw_pkt.hex()
                    injected_records.append(rec)
                    d_ms = float(pkt_info.get("delay_ms", 0.0))
                    if d_ms > 0:
                        time.sleep(d_ms / 1000.0)
            finally:
                udp.close()
        except Exception as exc:
            inject_error = f"{type(exc).__name__}: {exc}"

    _obs_cmd(f"spin {post_dispose_wait}", "spin_done")
    proc_post = sample_proc(p_obs.pid)
    _obs_cmd("snap post", "snap")

    if p_peer.stdin and p_peer.poll() is None:
        try:
            p_peer.stdin.write("health\nquit\n")
            p_peer.stdin.flush()
        except OSError:
            pass

    _obs_cmd("spin 0.50", "spin_done")
    proc_end = sample_proc(p_obs.pid)
    if p_obs.stdin and p_obs.poll() is None:
        try:
            p_obs.stdin.write("quit\n")
            p_obs.stdin.flush()
        except OSError:
            pass

    obs_timed_out = False
    try:
        p_obs.wait(timeout=3.5)
    except subprocess.TimeoutExpired:
        obs_timed_out = True
        p_obs.kill()
        p_obs.wait(timeout=2.0)

    try:
        p_peer.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        p_peer.kill()
        p_peer.wait(timeout=2.0)

    t_obs.join(timeout=1.0)
    obs_err_f.seek(0)
    obs_stderr = obs_err_f.read().decode("utf-8", errors="replace")
    obs_err_f.close()
    peer_err_f.seek(0)
    peer_stderr = peer_err_f.read().decode("utf-8", errors="replace")
    peer_err_f.close()

    with obs_lock:
        all_evs = list(obs_events)

    rx_events = [e for e in all_evs if e.get("event") in ("rx", "mismatch_rx")]
    snaps = {e["phase"]: e["snapshot"] for e in all_evs if e.get("event") == "snap"}
    ready_ev = next((e for e in all_evs if e.get("event") == "ready"), {})

    rss_d = (proc_post["VmRSS"] - proc_pre["VmRSS"]) if (proc_pre and proc_post and "VmRSS" in proc_pre and "VmRSS" in proc_post) else None
    fd_d = (proc_post["fd_count"] - proc_pre["fd_count"]) if (proc_pre and proc_post and "fd_count" in proc_pre and "fd_count" in proc_post) else None
    cpu_d = (proc_post["cpu_ticks"] - proc_pre["cpu_ticks"]) if (proc_pre and proc_post and "cpu_ticks" in proc_pre and "cpu_ticks" in proc_post) else None

    payload = {
        "schema": "r2f.s1-discovery-raw/v1",
        "mode": spec.get("mode", "wire_discovery"),
        "base_topic": spec["base_topic"],
        "synth_topic": spec["synth_topic"],
        "nonce": spec["nonce"],
        "rmw": sub_rmw,
        "peer_rmw": peer_rmw,
        "domain_id": dom,
        "spdp_port": spdp_mcast_port,
        "obs_meta_unicast_port": obs_meta_uc_port,
        "malloc_perturb": malloc_perturb,
        "sniff_error": sniff_error[0] if sniff_error else None,
        "inject_error": inject_error,
        "api_cft_error": ready_ev.get("api_cft_error"),
        "seed_info": seed_info,
        "obs_spdp_captured": obs_spdp_tpl is not None,
        "peer_spdp_captured": peer_spdp_tpl is not None,
        "peer_sedp_captured": peer_sedp_tpl is not None,
        "obs_spdp_template": obs_spdp_tpl.to_summary() if obs_spdp_tpl else None,
        "peer_sedp_template": peer_sedp_tpl.to_summary() if peer_sedp_tpl else None,
        "injected_packets": injected_records,
        "rx_events": rx_events,
        "graph_snapshots": snaps,
        "proc_metrics": {
            "pre_inject": proc_pre,
            "post_inject": proc_post,
            "pre_exit": proc_end,
            "rss_delta_kb": rss_d,
            "fd_delta": fd_d,
            "cpu_delta_ticks": cpu_d,
        },
        "observer_exit": {
            "returncode": p_obs.returncode,
            "signal_name": _signal_name(p_obs.returncode),
            "timed_out": obs_timed_out,
            "stderr_tail": obs_stderr[-1000:],
        },
        "peer_exit": {
            "returncode": p_peer.returncode,
            "signal_name": _signal_name(p_peer.returncode),
            "stderr_tail": peer_stderr[-500:],
        },
    }
    result_path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()
"""


class RtpsDiscoveryCarrier:
    """Carrier implementation (`accepts` / `apply`) for S1 SPDP/SEDP & discovery graph fuzzing."""

    carrier_id = "rtps_discovery_loopback"

    def accepts(self, scenario) -> bool:
        target_id = getattr(scenario, "target_id", "")
        return isinstance(target_id, str) and target_id.startswith("discovery.s1_")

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
        peer_rmw = str(prepared.get("peer_rmw") or execution.get("peer_rmw") or rmw)
        domain_id = int(execution["domain_id"])
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        malloc_perturb = execution.get("malloc_perturb", os.environ.get("MALLOC_PERTURB_"))

        nonce = str(prepared["nonce"])
        base_topic = str(prepared.get("base_topic", f"/r2f_s1_base_{nonce}"))
        synth_topic = str(prepared.get("synth_topic", f"/r2f_s1_synth_{nonce}"))
        src_root = str(Path(__file__).resolve().parents[2])

        spec_payload = {
            "mode": str(prepared.get("mode", "wire_discovery")),
            "base_topic": base_topic,
            "synth_topic": synth_topic,
            "mismatch_topic": f"/r2f_s1_mismatch_{nonce}",
            "nonce": nonce,
            "rmw": rmw,
            "peer_rmw": peer_rmw,
            "namespace": str(prepared.get("namespace", "/")),
            "api_cft_expression": prepared.get("api_cft_expression"),
            "api_cft_parameters": prepared.get("api_cft_parameters"),
            "enable_type_mismatch_sub": bool(prepared.get("enable_type_mismatch_sub", False)),
            "enable_second_participant": bool(prepared.get("enable_second_participant", False)),
            "post_dispose_wait_sec": float(prepared.get("post_dispose_wait_sec", 0.35)),
            "malloc_perturb": malloc_perturb,
            "mutation_spec": dict(prepared["mutation_spec"]),
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s1_disc_") as tmpdir:
            tmp = Path(tmpdir)
            spec_path = tmp / "spec.json"
            result_path = tmp / "result.json"
            harness_path = tmp / "s1_harness.py"
            fastdds_xml = tmp / "fastdds_udpv4.xml"

            spec_path.write_text(json.dumps(spec_payload, indent=2, sort_keys=True) + "\n")
            harness_path.write_text(_S1_NETNS_HARNESS)
            fastdds_xml.write_text(_FASTDDS_UDPV4_XML)

            env = dict(os.environ)
            env["RMW_IMPLEMENTATION"] = rmw
            env["ROS_DOMAIN_ID"] = str(domain_id)

            bash_cmd = (
                "ip link set lo up && ip link set lo multicast on && "
                f"source {ros_setup} && "
                f"{sys.executable} {harness_path} {src_root} {spec_path} {result_path} {fastdds_xml}"
            )
            started = time.monotonic()
            proc = subprocess.run(
                ["unshare", "-Urn", "bash", "-c", bash_cmd],
                env=env,
                capture_output=True,
                text=True,
                timeout=22.0,
                check=False,
            )
            elapsed = round(time.monotonic() - started, 4)

            if result_path.exists():
                raw_data = json.loads(result_path.read_text())
            else:
                raw_data = {
                    "schema": "r2f.s1-discovery-raw/v1",
                    "mode": spec_payload["mode"],
                    "base_topic": base_topic,
                    "synth_topic": synth_topic,
                    "nonce": nonce,
                    "rmw": rmw,
                    "peer_rmw": peer_rmw,
                    "domain_id": domain_id,
                    "obs_spdp_captured": False,
                    "peer_spdp_captured": False,
                    "peer_sedp_captured": False,
                    "injected_packets": [],
                    "rx_events": [],
                    "graph_snapshots": {},
                    "proc_metrics": {},
                    "observer_exit": {"returncode": proc.returncode, "signal_name": _signal_name(proc.returncode), "timed_out": False, "stderr_tail": proc.stderr[-1000:]},
                    "peer_exit": {"returncode": 0, "signal_name": None, "stderr_tail": ""},
                    "harness_error": f"s1_disc_rc={proc.returncode}: {proc.stderr[-500:]}",
                }

        raw_data["elapsed_sec"] = elapsed
        raw_data["operator_id"] = prepared["operator_id"]
        raw_data["operator_chain"] = prepared.get("operator_chain", prepared["operator_id"])
        raw_data["family"] = prepared["family"]
        raw_data["capabilities"] = list(prepared.get("capabilities", []))
        raw_data["expect_synth_visible_mid"] = bool(prepared.get("expect_synth_visible_mid", False))
        raw_data["expect_synth_cleared_post"] = bool(prepared.get("expect_synth_cleared_post", False))
        raw_data["expect_invalid_sedp_rejected"] = bool(prepared.get("expect_invalid_sedp_rejected", False))
        raw_data["target_id"] = getattr(scenario, "target_id", "discovery.s1_spdp_sedp_conformance.fuzz_v1")

        raw_path = output_dir / "raw.jsonl"
        raw_bytes = (json.dumps(raw_data, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
            "raw": raw_data,
        }
