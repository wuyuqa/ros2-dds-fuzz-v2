"""Pure external blackbox OMG RTPS Locator, SHM/DataSharing, Discovery Server & Netns Isolation carrier for S6.

Strictly scoped to isolated local sandboxed QA inside ``unshare -Urnm``:
- Mounts an isolated private ``128 MiB tmpfs`` on ``/dev/shm`` so out-of-the-box
  ROS 2 Jazzy nodes (with default Fast DDS SHM + UDPv4 dual-stack active) never
  touch or pollute host ``/dev/shm``, and kernel teardown reaps all segments.
- Provisions loopback ``lo`` (IPv4 ``127.0.0.1/8`` + IPv6 ``::1/128``, multicast on),
  ``dummy0`` (``172.30.0.1/24``), and ``veth0`` (``10.200.0.1/24``) paired with
  ``veth1`` (``10.200.0.2/24`` in an isolated child network namespace for genuine
  two-host ``LOCALHOST`` range isolation and virtual NIC ``down``/``up`` link-flap
  reconnection testing).
- Supports four declarative external blackbox transport modes:
  1. ``standard_wire_and_shm``: Out-of-the-box target node (``RELIABLE``,
     ``BEST_EFFORT``, ``ContentFilteredTopic`` subscribers + periodic ``out_stream``
     publisher) + baseline seed/health peer + external RTPS locator / SHM-locator /
     ``PID_DATA_SHARING`` / ``INFO_SRC`` / ``INFO_REPLY`` / port-migration /
     multi-locator fallback / reflection / duplicate-SN / SHM-SIGKILL stimuli.
  2. ``localhost_range_isolation``: Target node configured with public REP-2011
     ``ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST`` probed from a separate child
     network namespace across ``veth1 (10.200.0.2) -> veth0 (10.200.0.1)``.
  3. ``veth_link_flap``: Two-namespace ``veth0 <-> veth1`` session subjected to
     live ``ip link set veth0 down`` and ``up`` link disruption and recovery.
  4. ``discovery_server_reconnect``: Public ``ROS_DISCOVERY_SERVER`` client/server
     session using ``/opt/ros/jazzy/bin/fastdds discovery`` testing server
     crash/restart reconnection, multicast SPDP silence, and malformed server
     prefix / locator resilience.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping

from .rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_READER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_DEFAULT_UNICAST_LOCATOR,
    PID_DURABILITY,
    PID_ENDPOINT_GUID,
    PID_METATRAFFIC_UNICAST_LOCATOR,
    PID_PARTICIPANT_GUID,
    PID_PARTICIPANT_LEASE_DURATION,
    PID_RELIABILITY,
    PID_SENTINEL,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    build_rtps_builtin_data_packet,
    cdr_string_param,
    encode_parameter_list,
    extract_metatraffic_unicast_port,
    parse_rtps_builtin_packet,
)
from .rtps_wire_carrier import (
    ENCAP_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    RTPS_MAGIC,
    SUBMSG_DATA,
    SUBMSG_HEARTBEAT,
    SUBMSG_INFO_DST,
    _FASTDDS_UDPV4_XML,
    _pack_seq_num,
    _signal_name,
)

# OMG DDSI-RTPS v2.3 / Fast DDS Locator & Transport constants
PID_UNICAST_LOCATOR = 0x002F
PID_MULTICAST_LOCATOR = 0x0030
PID_METATRAFFIC_MULTICAST_LOCATOR = 0x0033
PID_DATA_SHARING = 0x8003

LOCATOR_KIND_INVALID = -1
LOCATOR_KIND_RESERVED = 0
LOCATOR_KIND_UDPV4 = 1
LOCATOR_KIND_UDPV6 = 2
LOCATOR_KIND_TCPV4 = 4
LOCATOR_KIND_SHM_FASTDDS = 16       # Authentic Fast DDS 2.14.x LOCATOR_KIND_SHM (0x10)
LOCATOR_KIND_SHM_LEGACY = 0x01000000

SUBMSG_ACKNACK = 0x06
SUBMSG_INFO_SRC = 0x0C
SUBMSG_INFO_REPLY_IP4 = 0x0D
SUBMSG_INFO_REPLY = 0x0F


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else (data + (b"\x00" * (4 - rem)))


def encode_rtps_locator(
    kind: int = LOCATOR_KIND_UDPV4,
    port: int = 7400,
    *,
    ipv4: str | None = None,
    ipv6: str | None = None,
    raw_addr: bytes | None = None,
) -> bytes:
    """Encode an OMG RTPS 24-byte Locator_t (<iI16s: kind, port, address[16])."""
    if raw_addr is not None:
        addr = bytes(raw_addr).ljust(16, b"\x00")[:16]
    elif ipv6 is not None:
        addr = ipaddress.IPv6Address(ipv6).packed
    elif ipv4 is not None:
        addr = (b"\x00" * 12) + socket.inet_aton(ipv4)
    else:
        addr = b"\x00" * 16
    return struct.pack("<iI16s", int(kind), int(port) & 0xFFFFFFFF, addr)


def encode_datasharing_pid(
    *,
    kind: int = 1,
    shm_dir: str = "/dev/shm",
    domain_ids: tuple[int, ...] = (0x5336444154415348,),
    num_domains_override: int | None = None,
) -> bytes:
    """Encode Fast DDS PID_DATA_SHARING (0x8003) parameter body."""
    dir_cdr = cdr_string_param(shm_dir.encode("utf-8", errors="replace"))
    dom_cnt = len(domain_ids) if num_domains_override is None else (int(num_domains_override) & 0xFFFFFFFF)
    dom_bytes = b"".join(struct.pack("<Q", int(d) & 0xFFFFFFFFFFFFFFFF) for d in domain_ids)
    return pad4(struct.pack("<I", int(kind) & 0xFFFFFFFF) + dir_cdr + struct.pack("<I", dom_cnt) + dom_bytes)


def build_info_src_submsg(
    guid_prefix: bytes,
    *,
    protocol_version: tuple[int, int] = (2, 3),
    vendor_id: tuple[int, int] = (1, 15),
) -> bytes:
    """Build RTPS INFO_SRC (0x0c) submessage (20-byte body)."""
    body = (
        b"\x00\x00\x00\x00"
        + bytes([protocol_version[0] & 0xFF, protocol_version[1] & 0xFF])
        + bytes([vendor_id[0] & 0xFF, vendor_id[1] & 0xFF])
        + bytes(guid_prefix).ljust(12, b"\x00")[:12]
    )
    return struct.pack("<BBH", SUBMSG_INFO_SRC, FLAG_ENDIAN_LE, len(body)) + body


def build_info_reply_ip4_submsg(
    unicast_ipv4: str,
    unicast_port: int,
    *,
    multicast_ipv4: str | None = None,
    multicast_port: int = 0,
) -> bytes:
    """Build RTPS INFO_REPLY_IP4 (0x0d) submessage."""
    flags = FLAG_ENDIAN_LE | (0x02 if multicast_ipv4 is not None else 0x00)
    uc = socket.inet_aton(unicast_ipv4) + struct.pack("<I", int(unicast_port) & 0xFFFFFFFF)
    mc = (
        (socket.inet_aton(multicast_ipv4) + struct.pack("<I", int(multicast_port) & 0xFFFFFFFF))
        if multicast_ipv4 is not None
        else (b"\x00" * 8)
    )
    body = uc + mc
    return struct.pack("<BBH", SUBMSG_INFO_REPLY_IP4, flags, len(body)) + body


def build_info_reply_submsg(
    unicast_locators: list[bytes],
    *,
    multicast_locators: list[bytes] | None = None,
    num_unicast_override: int | None = None,
    num_multicast_override: int | None = None,
    truncate_body_to: int | None = None,
) -> bytes:
    """Build RTPS INFO_REPLY (0x0f) submessage with optional bounds mutation."""
    has_mc = multicast_locators is not None
    flags = FLAG_ENDIAN_LE | (0x02 if has_mc else 0x00)
    n_uc = len(unicast_locators) if num_unicast_override is None else (int(num_unicast_override) & 0xFFFFFFFF)
    body = struct.pack("<I", n_uc) + b"".join(unicast_locators)
    if has_mc:
        mc_list = list(multicast_locators or [])
        n_mc = len(mc_list) if num_multicast_override is None else (int(num_multicast_override) & 0xFFFFFFFF)
        body += struct.pack("<I", n_mc) + b"".join(mc_list)
    if truncate_body_to is not None and truncate_body_to >= 0:
        body = pad4(body[:truncate_body_to])
    return struct.pack("<BBH", SUBMSG_INFO_REPLY, flags, len(body) & 0xFFFF) + body


def encode_cdr_string_payload(text: str) -> bytes:
    raw = text.encode("utf-8", errors="replace") + b"\x00"
    return pad4(ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", len(raw)) + raw)


def build_rtps_user_string_packet(
    *,
    protocol_header_prefix: bytes,
    sender_guid_prefix: bytes,
    dest_guid_prefix: bytes | None,
    reader_entity_id: bytes,
    writer_entity_id: bytes,
    seq_num: int,
    text: str,
    prefix_submsgs: bytes = b"",
    append_heartbeat: bool = True,
) -> bytes:
    """Build a complete RTPS user DATA (+ optional prefix INFO_* and trailing HEARTBEAT) datagram."""
    hdr = protocol_header_prefix[:8] + sender_guid_prefix[:12]
    dst_sm = (
        struct.pack("<BBH", SUBMSG_INFO_DST, FLAG_ENDIAN_LE, 12) + dest_guid_prefix[:12]
        if dest_guid_prefix is not None
        else b""
    )
    ser = encode_cdr_string_payload(text)
    body = (
        struct.pack("<HH", 0, 16)
        + reader_entity_id[:4]
        + writer_entity_id[:4]
        + _pack_seq_num(seq_num, "<")
        + ser
    )
    data_sm = struct.pack("<BBH", SUBMSG_DATA, FLAG_ENDIAN_LE | FLAG_DATA_PRESENT, len(body)) + body
    hb_sm = b""
    if append_heartbeat:
        hb_body = (
            reader_entity_id[:4]
            + writer_entity_id[:4]
            + _pack_seq_num(1, "<")
            + _pack_seq_num(seq_num, "<")
            + struct.pack("<I", max(1, int(seq_num)))
        )
        hb_sm = struct.pack("<BBH", SUBMSG_HEARTBEAT, FLAG_ENDIAN_LE, len(hb_body)) + hb_body
    return hdr + prefix_submsgs + dst_sm + data_sm + hb_sm


_S6_TARGET_NODE_SCRIPT = r"""
import json
import os
import sys
import time
import traceback

import rclpy
from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
from rclpy.subscription_content_filter_options import ContentFilterOptions
from std_msgs.msg import String

cfg = json.loads(sys.argv[1])
base_topic = cfg["base_topic"]
rel_topic = cfg["rel_topic"]
be_topic = cfg["be_topic"]
cft_topic = cfg["cft_topic"]
out_topic = cfg["out_topic"]
duration = float(cfg.get("duration_sec", 2.4))
enable_cft = bool(cfg.get("enable_cft", False))

summary = {
    "base_rx": [],
    "rel_rx": [],
    "be_rx": [],
    "cft_rx": [],
    "out_published": 0,
    "cft_native_active": False,
    "unhandled_errors": [],
    "graph_snapshot": {"topic_count": 0, "rel_pubs": 0, "base_pubs": 0, "graph_errors": []},
}

rclpy.init()
node = rclpy.create_node("s6_target")
qos_rel = QoSProfile(
    history=HistoryPolicy.KEEP_LAST,
    depth=30,
    reliability=ReliabilityPolicy.RELIABLE,
    durability=DurabilityPolicy.VOLATILE,
)
qos_be = QoSProfile(
    history=HistoryPolicy.KEEP_LAST,
    depth=30,
    reliability=ReliabilityPolicy.BEST_EFFORT,
    durability=DurabilityPolicy.VOLATILE,
)

sub_base = node.create_subscription(String, base_topic, lambda m: summary["base_rx"].append(m.data[:64]), qos_rel)
sub_rel = node.create_subscription(String, rel_topic, lambda m: summary["rel_rx"].append(m.data[:64]), qos_rel)
sub_be = node.create_subscription(String, be_topic, lambda m: summary["be_rx"].append(m.data[:64]), qos_be)
sub_cft = None
if enable_cft:
    try:
        cft_opts = ContentFilterOptions(
            filter_expression="data > %0",
            expression_parameters=["'M'"],
        )
        sub_cft = node.create_subscription(
            String,
            cft_topic,
            lambda m: summary["cft_rx"].append(m.data[:64]),
            qos_rel,
            content_filter_options=cft_opts,
        )
        summary["cft_native_active"] = bool(sub_cft.is_cft_enabled)
    except Exception as exc:
        summary["unhandled_errors"].append(f"cft_init:{type(exc).__name__}:{exc}")

pub_out = node.create_publisher(String, out_topic, qos_rel)
print("TARGET_READY=1", flush=True)

t0 = time.monotonic()
next_pub = t0 + 0.05
seq = 0
while (time.monotonic() - t0) < duration:
    now = time.monotonic()
    if now >= next_pub:
        msg = String()
        msg.data = f"OUT_{seq}"
        try:
            pub_out.publish(msg)
            summary["out_published"] += 1
            seq += 1
        except Exception as exc:
            summary["unhandled_errors"].append(f"pub_out:{type(exc).__name__}:{exc}")
        next_pub = now + 0.06
    try:
        rclpy.spin_once(node, timeout_sec=0.03)
    except Exception as exc:
        summary["unhandled_errors"].append(f"spin:{type(exc).__name__}:{exc}")

try:
    topics = node.get_topic_names_and_types()
    summary["graph_snapshot"]["topic_count"] = len(topics)
    summary["graph_snapshot"]["rel_pubs"] = len(node.get_publishers_info_by_topic(rel_topic))
    summary["graph_snapshot"]["base_pubs"] = len(node.get_publishers_info_by_topic(base_topic))
except Exception as exc:
    summary["graph_snapshot"]["graph_errors"].append(f"{type(exc).__name__}:{exc}")

print("TARGET_SUMMARY=" + json.dumps(summary, ensure_ascii=False), flush=True)
try:
    node.destroy_node()
    rclpy.shutdown()
except Exception:
    pass
"""

_S6_SANDBOX_DRIVER = r"""
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time

src_root = sys.argv[1]
cfg_path = sys.argv[2]
out_raw_path = sys.argv[3]
sys.path.insert(0, src_root)

from r2f.runtime.rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_READER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_DEFAULT_UNICAST_LOCATOR,
    PID_DURABILITY,
    PID_ENDPOINT_GUID,
    PID_METATRAFFIC_UNICAST_LOCATOR,
    PID_PARTICIPANT_GUID,
    PID_RELIABILITY,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    build_rtps_builtin_data_packet,
    cdr_string_param,
    encode_parameter_list,
    extract_metatraffic_unicast_port,
    parse_rtps_builtin_packet,
)
from r2f.runtime.rtps_wire_carrier import (
    FLAG_ENDIAN_LE,
    RTPS_MAGIC,
    SUBMSG_HEARTBEAT,
    _FASTDDS_UDPV4_XML,
    _pack_seq_num,
    _signal_name,
)
from r2f.runtime.transport_locator_carrier import (
    LOCATOR_KIND_INVALID,
    LOCATOR_KIND_RESERVED,
    LOCATOR_KIND_SHM_FASTDDS,
    LOCATOR_KIND_SHM_LEGACY,
    LOCATOR_KIND_TCPV4,
    LOCATOR_KIND_UDPV4,
    LOCATOR_KIND_UDPV6,
    PID_DATA_SHARING,
    PID_METATRAFFIC_MULTICAST_LOCATOR,
    PID_MULTICAST_LOCATOR,
    PID_UNICAST_LOCATOR,
    build_info_reply_ip4_submsg,
    build_info_reply_submsg,
    build_info_src_submsg,
    build_rtps_user_string_packet,
    encode_datasharing_pid,
    encode_rtps_locator,
)

cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
rmw = cfg["rmw"]
domain_id = int(cfg["domain_id"])
mut = dict(cfg.get("mutation_spec") or {})
transport_mode = str(mut.get("transport_mode") or "standard_wire_and_shm")
wire_steps = list(mut.get("wire_steps") or [])
peer_cfg = dict(mut.get("peer_config") or {})
target_overrides = dict(mut.get("target_overrides") or {})
target_dur = float(target_overrides.get("duration_sec") or cfg.get("target_duration_sec", 2.45))
malloc_perturb = cfg.get("malloc_perturb", 42)


def read_proc_stats(pid: int) -> dict:
    info = {"VmRSS": 0, "VmSize": 0, "fd_count": 0}
    try:
        for ln in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("VmRSS:"):
                info["VmRSS"] = int(ln.split()[1])
            elif ln.startswith("VmSize:"):
                info["VmSize"] = int(ln.split()[1])
        info["fd_count"] = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        pass
    return info


def kill_pgrp(proc):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.communicate(timeout=1.5)
    except Exception:
        pass


def parse_target_output(stdout_text: str) -> tuple[bool, dict]:
    t_ready = "TARGET_READY=1" in stdout_text
    t_sum = {}
    for ln in stdout_text.splitlines():
        if ln.startswith("TARGET_SUMMARY="):
            try:
                t_sum = json.loads(ln[len("TARGET_SUMMARY="):])
            except Exception:
                pass
    return t_ready, t_sum


def drain_udp_packets(sock: socket.socket) -> tuple[int, int]:
    total_rtps = 0
    user_out = 0
    while True:
        try:
            pkt, _ = sock.recvfrom(65535)
            if pkt.startswith(RTPS_MAGIC):
                total_rtps += 1
                if b"OUT_" in pkt:
                    user_out += 1
        except (BlockingIOError, socket.timeout, OSError):
            break
    return total_rtps, user_out


def make_base_env(use_rmw: str, dom: int, *, force_udp_only: bool = False) -> dict:
    env = os.environ.copy()
    env["RMW_IMPLEMENTATION"] = use_rmw
    env["ROS_DOMAIN_ID"] = str(dom)
    env["PYTHONUNBUFFERED"] = "1"
    if malloc_perturb:
        env["MALLOC_PERTURB_"] = str(int(malloc_perturb) & 0xFF)
    env.pop("ROS_DISCOVERY_SERVER", None)
    env.pop("ROS_AUTOMATIC_DISCOVERY_RANGE", None)
    env.pop("ROS_STATIC_PEERS", None)
    if force_udp_only and use_rmw == "rmw_fastrtps_cpp":
        xml_p = Path("/tmp/s6_udp_only.xml")
        xml_p.write_text(_FASTDDS_UDPV4_XML, encoding="utf-8")
        env["FASTRTPS_DEFAULT_PROFILES_FILE"] = str(xml_p)
    else:
        env.pop("FASTRTPS_DEFAULT_PROFILES_FILE", None)
    return env


def open_spdp_capturer(dom: int, *, also_unicast_p1: bool = False):
    spdp_mc = 7400 + 250 * dom
    socks = []
    mc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    mc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        mc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except OSError:
        pass
    mc.bind(("0.0.0.0", spdp_mc))
    for ip in ("127.0.0.1", "10.200.0.1"):
        try:
            mreq = struct.pack("4s4s", socket.inet_aton("239.255.0.1"), socket.inet_aton(ip))
            mc.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except OSError:
            pass
    mc.settimeout(0.12)
    socks.append(mc)
    if also_unicast_p1:
        uc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        uc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            uc.bind(("127.0.0.1", 7400 + 250 * dom + 12))
            uc.settimeout(0.12)
            socks.append(uc)
        except OSError:
            uc.close()
    return socks, spdp_mc


def wait_spdp_template(socks, spdp_mc: int, timeout_sec: float = 1.8):
    t_end = time.monotonic() + timeout_sec
    while time.monotonic() < t_end:
        for sk in socks:
            try:
                pkt, addr = sk.recvfrom(65535)
                tpl = parse_rtps_builtin_packet(pkt, src_port=addr[1], dst_port=spdp_mc)
                if tpl is not None and tpl.writer_entity_id == ENTITY_SPDP_WRITER:
                    return tpl
            except (socket.timeout, BlockingIOError, OSError):
                pass
    return None


raw = {
    "rmw": rmw,
    "domain_id": domain_id,
    "operator_id": cfg.get("operator_id", ""),
    "operator_chain": cfg.get("operator_chain", ""),
    "family": cfg.get("family", ""),
    "transport_mode": transport_mode,
    "mutation_spec": mut,
    "oracle_expectations": dict(cfg.get("oracle_expectations") or {}),
    "target_ready": False,
    "seed_ready": False,
    "stimulus_applied": False,
    "templates_captured": False,
    "wire_packet_count": 0,
    "wire_receipts": [],
    "peer_errors": [],
    "target_rc": None,
    "target_signal": None,
    "target_timed_out": False,
    "target_stderr": "",
    "target_summary": {},
    "transport_observations": {},
    "shm_snapshot": {"pre": [], "peak": [], "post": []},
    "proc_pre": {"VmRSS": 0, "VmSize": 0, "fd_count": 0},
    "proc_peak": {"VmRSS": 0, "VmSize": 0, "fd_count": 0},
}

base_topic = cfg["base_topic"]
rel_topic = cfg["rel_topic"]
be_topic = cfg["be_topic"]
cft_topic = cfg["cft_topic"]
out_topic = cfg["out_topic"]

target_script_path = Path("/tmp/s6_target_node.py")
target_script_path.write_text(cfg["target_script_source"], encoding="utf-8")

raw["shm_snapshot"]["pre"] = sorted(os.listdir("/dev/shm"))

# ============================================================================
# MODE 1: discovery_server_reconnect (ROS_DISCOVERY_SERVER public entrypoint)
# ============================================================================
if transport_mode == "discovery_server_reconnect":
    ds_port = int(peer_cfg.get("ds_port", 11880 + (domain_id % 50)))
    do_restart = bool(peer_cfg.get("ds_kill_and_restart", False))
    do_malformed_wire = bool(peer_cfg.get("ds_malformed_wire", False))
    eff_dur = max(target_dur, 5.2 if do_restart else 3.2)

    ds_cmd = ["/opt/ros/jazzy/bin/fastdds", "discovery", "-i", "0", "-l", "127.0.0.1", "-p", str(ds_port)]
    ds1 = subprocess.Popen(ds_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    time.sleep(0.55)
    ds1_started = (ds1.poll() is None)

    cap_socks, spdp_mc = open_spdp_capturer(domain_id)
    for sk in cap_socks:
        sk.setblocking(False)

    t_env = make_base_env(rmw, domain_id)
    t_env["ROS_DISCOVERY_SERVER"] = f"127.0.0.1:{ds_port}"
    t_arg = json.dumps({
        "base_topic": base_topic,
        "rel_topic": rel_topic,
        "be_topic": be_topic,
        "cft_topic": cft_topic,
        "out_topic": out_topic,
        "duration_sec": eff_dur,
        "enable_cft": False,
    })
    tp = subprocess.Popen(
        ["/usr/bin/python3", str(target_script_path), t_arg],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    time.sleep(0.35)
    raw["proc_pre"] = read_proc_stats(tp.pid)

    # Check if target leaked multicast SPDP despite ROS_DISCOVERY_SERVER!
    spdp_leaked = 0
    for sk in cap_socks:
        tot_p, _ = drain_udp_packets(sk)
        spdp_leaked += tot_p
        sk.close()

    # Standard DS client peer (rmw_fastrtps_cpp with ROS_DISCOVERY_SERVER)
    ds_peer_env = make_base_env("rmw_fastrtps_cpp", domain_id)
    ds_peer_env["ROS_DISCOVERY_SERVER"] = f"127.0.0.1:{ds_port}"
    pub_code = (
        "import rclpy, sys, time\n"
        "from std_msgs.msg import String\n"
        "topic, tag, cnt = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
        "rclpy.init()\n"
        "n = rclpy.create_node('s6_ds_' + tag.lower())\n"
        "p = n.create_publisher(String, topic, 20)\n"
        "for i in range(cnt):\n"
        "    m = String(); m.data = f'{tag}_{i}'; p.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.03); time.sleep(0.11)\n"
        "n.destroy_node(); rclpy.shutdown()\n"
    )
    pre_p = subprocess.Popen(
        ["/usr/bin/python3", "-c", pub_code, base_topic, "SEED_DS", "10"],
        env=ds_peer_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        pre_p.communicate(timeout=4.0)
    except subprocess.TimeoutExpired:
        kill_pgrp(pre_p)

    if do_malformed_wire:
        s_mal = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bad_ds_prefix = b"\x44\x53\xff\x5f\x45\x50\x52\x4f\x53\x49\x4d\x41"
        bad_params = [
            (PID_PARTICIPANT_GUID, bad_ds_prefix + ENTITY_PARTICIPANT),
            (PID_METATRAFFIC_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_INVALID, 0, ipv4="0.0.0.0")),
            (PID_METATRAFFIC_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, ds_port, ipv4="127.0.0.1")),
            (PID_DEFAULT_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_SHM_FASTDDS, 0, raw_addr=b"\xff" * 16)),
        ]
        mal_pkt = build_rtps_builtin_data_packet(
            protocol_header_prefix=b"RTPS\x02\x03\x01\x0f",
            sender_guid_prefix=bad_ds_prefix,
            dest_guid_prefix=None,
            reader_entity_id=ENTITY_SPDP_READER,
            writer_entity_id=ENTITY_SPDP_WRITER,
            seq_num=1,
            pl_body=encode_parameter_list(bad_params),
        )
        s_mal.sendto(mal_pkt, ("127.0.0.1", ds_port))
        raw["wire_packet_count"] += 1
        raw["wire_receipts"].append({
            "kind": "DS_MALFORMED_PREFIX_LOCATOR",
            "dst_port": ds_port,
            "len": len(mal_pkt),
            "sha256": hashlib.sha256(mal_pkt).hexdigest(),
        })
        s_mal.close()

    ds2 = None
    ds_restarted_ok = True
    if do_restart:
        kill_pgrp(ds1)
        ds1 = None
        time.sleep(0.15)
        ds2 = subprocess.Popen(ds_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        time.sleep(0.55)
        ds_restarted_ok = (ds2.poll() is None)

    raw["proc_peak"] = read_proc_stats(tp.pid)
    post_cnt = "16" if do_restart else "10"
    post_p = subprocess.Popen(
        ["/usr/bin/python3", "-c", pub_code, base_topic, "HEALTH_DS", post_cnt],
        env=ds_peer_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        post_p.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        kill_pgrp(post_p)

    try:
        t_out, t_err = tp.communicate(timeout=4.5)
    except subprocess.TimeoutExpired:
        raw["target_timed_out"] = True
        kill_pgrp(tp)
        t_out, t_err = "", "target_timed_out"

    kill_pgrp(ds1)
    kill_pgrp(ds2)

    t_ready, t_sum = parse_target_output(t_out)
    base_rx = list(t_sum.get("base_rx") or [])
    ds_pre_rx = sum(1 for x in base_rx if str(x).startswith("SEED_DS_"))
    ds_post_rx = sum(1 for x in base_rx if str(x).startswith("HEALTH_DS_"))

    raw["target_ready"] = bool(t_ready and ds1_started and ds_restarted_ok)
    # Note: Cyclone DDS lacks ROS_DISCOVERY_SERVER support so ds_pre_rx==0 is the SUT observation, not harness failure
    raw["seed_ready"] = bool(ds1_started and (ds_pre_rx > 0 or rmw != "rmw_fastrtps_cpp"))
    raw["stimulus_applied"] = bool(ds1_started and ds_restarted_ok)
    raw["target_rc"] = tp.returncode
    raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
    raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
    raw["target_summary"] = t_sum
    raw["transport_observations"] = {
        "ds_port": ds_port,
        "ds_kill_and_restart": do_restart,
        "ds_malformed_wire": do_malformed_wire,
        "ds_pre_rx": ds_pre_rx,
        "ds_post_rx": ds_post_rx,
        "spdp_multicast_leaked_under_ds": spdp_leaked,
    }

# ============================================================================
# MODE 2: localhost_range_isolation (Two separate network namespaces over veth)
# ============================================================================
elif transport_mode == "localhost_range_isolation":
    rem_holder = cfg.get("remote_netns_pid")
    cap_socks, spdp_mc = open_spdp_capturer(domain_id, also_unicast_p1=True)

    t_env = make_base_env(rmw, domain_id)
    t_env["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "LOCALHOST"
    t_arg = json.dumps({
        "base_topic": base_topic,
        "rel_topic": rel_topic,
        "be_topic": be_topic,
        "cft_topic": cft_topic,
        "out_topic": out_topic,
        "duration_sec": max(target_dur, 2.5),
        "enable_cft": False,
    })
    tp = subprocess.Popen(
        ["/usr/bin/python3", str(target_script_path), t_arg],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    spdp_tpl = wait_spdp_template(cap_socks, spdp_mc, timeout_sec=1.5)
    for sk in cap_socks:
        sk.close()
    raw["proc_pre"] = read_proc_stats(tp.pid)

    # Localhost baseline + health peer (must succeed on 127.0.0.1!)
    lh_peer_code = (
        "import rclpy, sys, time\n"
        "from std_msgs.msg import String\n"
        "topic = sys.argv[1]\n"
        "rclpy.init()\n"
        "n = rclpy.create_node('s6_lh_local_peer')\n"
        "p = n.create_publisher(String, topic, 10)\n"
        "for i in range(4):\n"
        "    m = String(); m.data = f'SEED_{i}'; p.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.03); time.sleep(0.08)\n"
        "time.sleep(0.75)\n"
        "for i in range(4):\n"
        "    m = String(); m.data = f'HEALTH_{i}'; p.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.03); time.sleep(0.08)\n"
        "n.destroy_node(); rclpy.shutdown()\n"
    )
    lh_peer = subprocess.Popen(
        ["/usr/bin/python3", "-c", lh_peer_code, base_topic],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )

    remote_sent = False
    if spdp_tpl is not None and rem_holder:
        raw["templates_captured"] = True
        meta_uc = extract_metatraffic_unicast_port(spdp_tpl.parameters, 7410 + 250 * domain_id)
        user_uc = 7411 + 250 * domain_id
        for pid_k, val in spdp_tpl.parameters:
            if pid_k == PID_DEFAULT_UNICAST_LOCATOR and len(val) >= 24:
                lk, lp = struct.unpack("<iI", val[:8])
                if lk == LOCATOR_KIND_UDPV4 and lp > 0:
                    user_uc = lp

        rem_loc = encode_rtps_locator(LOCATOR_KIND_UDPV4, 49222, ipv4="10.200.0.2")
        rem_pref = b"\xaa\xbb\xcc\xdd\xee\xff\x10\xc8\x00\x02\x77\x01"
        weid = b"\x00\x00\x31\x03"
        sp_params = [
            (k, v) for k, v in spdp_tpl.parameters
            if k not in (PID_PARTICIPANT_GUID, PID_METATRAFFIC_UNICAST_LOCATOR, PID_DEFAULT_UNICAST_LOCATOR, PID_UNICAST_LOCATOR, PID_MULTICAST_LOCATOR)
        ]
        sp_params.insert(0, (PID_PARTICIPANT_GUID, rem_pref + ENTITY_PARTICIPANT))
        sp_params.append((PID_METATRAFFIC_UNICAST_LOCATOR, rem_loc))
        sp_params.append((PID_DEFAULT_UNICAST_LOCATOR, rem_loc))

        pkt_spdp = build_rtps_builtin_data_packet(
            protocol_header_prefix=spdp_tpl.header,
            sender_guid_prefix=rem_pref,
            dest_guid_prefix=spdp_tpl.guid_prefix,
            reader_entity_id=ENTITY_SPDP_READER,
            writer_entity_id=ENTITY_SPDP_WRITER,
            seq_num=1,
            pl_body=encode_parameter_list(sp_params),
        )
        pkt_sedp = build_rtps_builtin_data_packet(
            protocol_header_prefix=spdp_tpl.header,
            sender_guid_prefix=rem_pref,
            dest_guid_prefix=spdp_tpl.guid_prefix,
            reader_entity_id=ENTITY_SEDP_PUB_READER,
            writer_entity_id=ENTITY_SEDP_PUB_WRITER,
            seq_num=1,
            pl_body=encode_parameter_list([
                (PID_ENDPOINT_GUID, rem_pref + weid),
                (PID_PARTICIPANT_GUID, rem_pref + ENTITY_PARTICIPANT),
                (PID_TOPIC_NAME, cdr_string_param(("rt" + rel_topic).encode("utf-8"))),
                (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                (PID_RELIABILITY, struct.pack("<III", 2, 0, 0)),
                (PID_DURABILITY, struct.pack("<I", 0)),
                (PID_UNICAST_LOCATOR, rem_loc),
            ]),
            append_heartbeat=True,
            heartbeat_count=1,
        )
        pkt_data = build_rtps_user_string_packet(
            protocol_header_prefix=spdp_tpl.header,
            sender_guid_prefix=rem_pref,
            dest_guid_prefix=spdp_tpl.guid_prefix,
            reader_entity_id=b"\x00\x00\x00\x00",
            writer_entity_id=weid,
            seq_num=1,
            text="REMOTE_NETNS_LAN_INJECT_1",
        )
        ns_py = (
            "import socket, time\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s.bind(('10.200.0.2', 49222))\n"
            f"s.sendto(bytes.fromhex('{pkt_spdp.hex()}'), ('10.200.0.1', {meta_uc}))\n"
            "time.sleep(0.08)\n"
            f"s.sendto(bytes.fromhex('{pkt_sedp.hex()}'), ('10.200.0.1', {meta_uc}))\n"
            "time.sleep(0.14)\n"
            f"s.sendto(bytes.fromhex('{pkt_data.hex()}'), ('10.200.0.1', {user_uc}))\n"
            "s.close()\n"
        )
        rc_ns = subprocess.run(
            ["nsenter", f"--net=/proc/{rem_holder}/ns/net", "/usr/bin/python3", "-c", ns_py],
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if rc_ns.returncode == 0:
            remote_sent = True
            raw["wire_packet_count"] = 3
            for knd, pbytes, prt in [("REMOTE_LAN_SPDP", pkt_spdp, meta_uc), ("REMOTE_LAN_SEDP", pkt_sedp, meta_uc), ("REMOTE_LAN_DATA", pkt_data, user_uc)]:
                raw["wire_receipts"].append({
                    "kind": knd,
                    "dst_port": prt,
                    "len": len(pbytes),
                    "sha256": hashlib.sha256(pbytes).hexdigest(),
                })
        else:
            raw["peer_errors"].append(f"nsenter_rc={rc_ns.returncode}:{rc_ns.stderr[:160]}")

    raw["proc_peak"] = read_proc_stats(tp.pid)
    try:
        lh_peer.communicate(timeout=4.0)
    except subprocess.TimeoutExpired:
        kill_pgrp(lh_peer)
    try:
        t_out, t_err = tp.communicate(timeout=4.5)
    except subprocess.TimeoutExpired:
        raw["target_timed_out"] = True
        kill_pgrp(tp)
        t_out, t_err = "", "target_timed_out"

    t_ready, t_sum = parse_target_output(t_out)
    base_rx = list(t_sum.get("base_rx") or [])
    rel_rx = list(t_sum.get("rel_rx") or [])
    rel_pubs = int((t_sum.get("graph_snapshot") or {}).get("rel_pubs", 0))
    raw["target_ready"] = t_ready
    raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
    raw["stimulus_applied"] = remote_sent
    raw["target_rc"] = tp.returncode
    raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
    raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
    raw["target_summary"] = t_sum
    raw["transport_observations"] = {
        "localhost_range_active": True,
        "remote_netns_lan_discovered_pubs": rel_pubs,
        "remote_netns_lan_injected_rx": [x for x in rel_rx if "REMOTE_NETNS_LAN" in str(x)],
    }

# ============================================================================
# MODE 3: veth_link_flap (Two-netns veth0 <-> veth1 link down / up recovery)
# ============================================================================
elif transport_mode == "veth_link_flap":
    rem_holder = cfg.get("remote_netns_pid")
    # Route multicast exclusively over veth0 (parent) <-> veth1 (child) for genuine two-host NIC link test
    subprocess.run(["ip", "route", "replace", "224.0.0.0/4", "dev", "veth0"], check=False)
    if rem_holder:
        subprocess.run(
            ["nsenter", f"--net=/proc/{rem_holder}/ns/net", "ip", "route", "replace", "224.0.0.0/4", "dev", "veth1"],
            check=False,
        )

    t_env = make_base_env(rmw, domain_id, force_udp_only=True)
    t_arg = json.dumps({
        "base_topic": base_topic,
        "rel_topic": rel_topic,
        "be_topic": be_topic,
        "cft_topic": cft_topic,
        "out_topic": out_topic,
        "duration_sec": max(target_dur, 3.6),
        "enable_cft": False,
    })
    tp = subprocess.Popen(
        ["/usr/bin/python3", str(target_script_path), t_arg],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    time.sleep(0.35)
    raw["proc_pre"] = read_proc_stats(tp.pid)

    rem_pub_code = (
        "import rclpy, sys, time\n"
        "from std_msgs.msg import String\n"
        "topic = sys.argv[1]\n"
        "rclpy.init()\n"
        "n = rclpy.create_node('s6_veth_peer')\n"
        "p = n.create_publisher(String, topic, 20)\n"
        "for i in range(9):\n"
        "    m = String(); m.data = f'SEED_VETH_{i}'; p.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.09)\n"
        "time.sleep(0.75)\n"
        "for i in range(12):\n"
        "    m = String(); m.data = f'HEALTH_VETH_{i}'; p.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.09)\n"
        "n.destroy_node(); rclpy.shutdown()\n"
    )
    rem_cmd = (
        ["nsenter", f"--net=/proc/{rem_holder}/ns/net", "/usr/bin/python3", "-c", rem_pub_code, base_topic]
        if rem_holder
        else ["/usr/bin/python3", "-c", rem_pub_code, base_topic]
    )
    rp = subprocess.Popen(rem_cmd, env=t_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    time.sleep(0.95)
    # Flap veth0 link down for 0.45s then restore up + multicast route!
    rc_dn = subprocess.run(["ip", "link", "set", "veth0", "down"], capture_output=True)
    time.sleep(0.45)
    rc_up = subprocess.run(["ip", "link", "set", "veth0", "up"], capture_output=True)
    subprocess.run(["ip", "route", "replace", "224.0.0.0/4", "dev", "veth0"], check=False)

    raw["proc_peak"] = read_proc_stats(tp.pid)
    try:
        rp.communicate(timeout=4.5)
    except subprocess.TimeoutExpired:
        kill_pgrp(rp)
    try:
        t_out, t_err = tp.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        raw["target_timed_out"] = True
        kill_pgrp(tp)
        t_out, t_err = "", "target_timed_out"

    t_ready, t_sum = parse_target_output(t_out)
    base_rx = list(t_sum.get("base_rx") or [])
    pre_veth = sum(1 for x in base_rx if str(x).startswith("SEED_VETH_"))
    post_veth = sum(1 for x in base_rx if str(x).startswith("HEALTH_VETH_"))
    raw["target_ready"] = t_ready
    raw["seed_ready"] = pre_veth > 0
    raw["stimulus_applied"] = (rc_dn.returncode == 0 and rc_up.returncode == 0)
    raw["target_rc"] = tp.returncode
    raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
    raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
    raw["target_summary"] = t_sum
    raw["transport_observations"] = {
        "veth_link_flapped": True,
        "pre_flap_rx": pre_veth,
        "post_flap_rx": post_veth,
    }

# ============================================================================
# MODE 4: standard_wire_and_shm (Out-of-the-box default SHM+UDPv4 + wire stimuli)
# ============================================================================
else:
    cap_socks, spdp_mc = open_spdp_capturer(domain_id)
    enable_cft = bool(target_overrides.get("enable_cft", False) or peer_cfg.get("cft_mixed_shm_udp", False))
    t_env = make_base_env(rmw, domain_id, force_udp_only=False)
    t_arg = json.dumps({
        "base_topic": base_topic,
        "rel_topic": rel_topic,
        "be_topic": be_topic,
        "cft_topic": cft_topic,
        "out_topic": out_topic,
        "duration_sec": target_dur,
        "enable_cft": enable_cft,
    })
    tp = subprocess.Popen(
        ["/usr/bin/python3", str(target_script_path), t_arg],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    spdp_tpl = wait_spdp_template(cap_socks, spdp_mc, timeout_sec=1.6)
    for sk in cap_socks:
        sk.close()
    raw["proc_pre"] = read_proc_stats(tp.pid)

    # Baseline + post-stimulus health peer (default transport!)
    peer_code = (
        "import rclpy, sys, time\n"
        "from std_msgs.msg import String\n"
        "b_topic, c_topic, do_cft, total_dur = sys.argv[1], sys.argv[2], sys.argv[3]=='1', float(sys.argv[4])\n"
        "rclpy.init()\n"
        "n = rclpy.create_node('s6_base_peer')\n"
        "pb = n.create_publisher(String, b_topic, 20)\n"
        "pc = n.create_publisher(String, c_topic, 20) if do_cft else None\n"
        "for i in range(4):\n"
        "    m = String(); m.data = f'SEED_{i}'; pb.publish(m)\n"
        "    if pc is not None:\n"
        "        mc1 = String(); mc1.data = f'PASS_SHM_{i}'; pc.publish(mc1)\n"
        "        mc2 = String(); mc2.data = f'BLOCK_SHM_{i}'; pc.publish(mc2)\n"
        "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.06)\n"
        "wait_mid = max(0.35, total_dur - 1.15)\n"
        "t_mid = time.monotonic()\n"
        "while time.monotonic() - t_mid < wait_mid:\n"
        "    rclpy.spin_once(n, timeout_sec=0.05)\n"
        "for i in range(5):\n"
        "    m = String(); m.data = f'HEALTH_{i}'; pb.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.07)\n"
        "n.destroy_node(); rclpy.shutdown()\n"
    )
    bp = subprocess.Popen(
        ["/usr/bin/python3", "-c", peer_code, base_topic, cft_topic, "1" if enable_cft else "0", str(target_dur)],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )

    extra_procs = []
    obs = {}

    # Optional: mixed UDP-only peer alongside SHM peer into ContentFilteredTopic
    if peer_cfg.get("cft_mixed_shm_udp"):
        udp_env = make_base_env(rmw, domain_id, force_udp_only=True)
        cft_udp_code = (
            "import rclpy, sys, time\n"
            "from std_msgs.msg import String\n"
            "c_topic = sys.argv[1]\n"
            "rclpy.init()\n"
            "n = rclpy.create_node('s6_udp_cft_peer')\n"
            "pc = n.create_publisher(String, c_topic, 20)\n"
            "for i in range(6):\n"
            "    m1 = String(); m1.data = f'PASS_UDP_{i}'; pc.publish(m1)\n"
            "    m2 = String(); m2.data = f'BLOCK_UDP_{i}'; pc.publish(m2)\n"
            "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.08)\n"
            "n.destroy_node(); rclpy.shutdown()\n"
        )
        up_p = subprocess.Popen(
            ["/usr/bin/python3", "-c", cft_udp_code, cft_topic],
            env=udp_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        extra_procs.append(up_p)

    # Optional: SHM peer abrupt SIGKILL mid-high-rate burst creating stale /dev/shm segments/ports
    if peer_cfg.get("shm_abrupt_kill_burst"):
        burst_rounds = int(peer_cfg.get("shm_kill_rounds", 2))
        burst_code = (
            "import rclpy, sys, time\n"
            "from std_msgs.msg import String\n"
            "topic = sys.argv[1]\n"
            "rclpy.init()\n"
            "n = rclpy.create_node('s6_shm_burst_kill')\n"
            "p = n.create_publisher(String, topic, 20)\n"
            "time.sleep(0.22)\n"
            "pad = 'S' * 16384; i = 0\n"
            "while True:\n"
            "    m = String(); m.data = f'SHM_BURST_{i}_' + pad; p.publish(m); i += 1\n"
        )
        for _ in range(burst_rounds):
            kp = subprocess.Popen(
                ["/usr/bin/python3", "-c", burst_code, rel_topic],
                env=t_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            time.sleep(0.42)
            kill_pgrp(kp)
        obs["shm_abrupt_kill_rounds"] = burst_rounds

    # Optional: Cross-domain (domain_id + 1) isolation check
    if peer_cfg.get("cross_domain_probe"):
        other_dom = (domain_id + 1) if domain_id < 220 else (domain_id - 1)
        xd_env = make_base_env(rmw, other_dom, force_udp_only=False)
        xd_code = (
            "import rclpy, sys, time\n"
            "from std_msgs.msg import String\n"
            "t1, t2 = sys.argv[1], sys.argv[2]\n"
            "rclpy.init()\n"
            "n = rclpy.create_node('s6_xdom_peer')\n"
            "p1 = n.create_publisher(String, t1, 10); p2 = n.create_publisher(String, t2, 10)\n"
            "for i in range(6):\n"
            "    m = String(); m.data = f'XDOM_LEAK_{i}'; p1.publish(m); p2.publish(m)\n"
            "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.06)\n"
            "n.destroy_node(); rclpy.shutdown()\n"
        )
        xdp = subprocess.Popen(
            ["/usr/bin/python3", "-c", xd_code, base_topic, rel_topic],
            env=xd_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        extra_procs.append(xdp)
        obs["cross_domain_tested"] = other_dom

    # Execute declarative wire_steps if spdp_tpl captured!
    if spdp_tpl is not None:
        raw["templates_captured"] = True
        meta_uc = extract_metatraffic_unicast_port(spdp_tpl.parameters, 7410 + 250 * domain_id)
        user_uc = 7411 + 250 * domain_id
        target_shm_addr = b"U\xc1\xa5\x00" + (b"\x00" * 12)
        target_shm_ports = []
        for pid_k, val in spdp_tpl.parameters:
            if pid_k in (PID_DEFAULT_UNICAST_LOCATOR, PID_METATRAFFIC_UNICAST_LOCATOR) and len(val) >= 24:
                lk, lp = struct.unpack("<iI", val[:8])
                if lk == LOCATOR_KIND_UDPV4 and pid_k == PID_DEFAULT_UNICAST_LOCATOR and lp > 0:
                    user_uc = lp
                elif lk == LOCATOR_KIND_SHM_FASTDDS:
                    target_shm_addr = val[8:24]
                    target_shm_ports.append(lp)

        s_meta = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_meta.bind(("127.0.0.1", 0))
        s_meta.setblocking(False)
        p_meta = s_meta.getsockname()[1]

        s_rx_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_rx_a.bind(("127.0.0.1", 0))
        s_rx_a.setblocking(False)
        port_a = s_rx_a.getsockname()[1]

        s_rx_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_rx_b.bind(("127.0.0.1", 0))
        s_rx_b.setblocking(False)
        port_b = s_rx_b.getsockname()[1]

        s_reply = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s_reply.bind(("127.0.0.1", 0))
        s_reply.setblocking(False)
        port_reply = s_reply.getsockname()[1]

        base_spdp_clean = [
            (k, v) for k, v in spdp_tpl.parameters
            if k not in (
                PID_PARTICIPANT_GUID,
                PID_METATRAFFIC_UNICAST_LOCATOR,
                PID_DEFAULT_UNICAST_LOCATOR,
                PID_UNICAST_LOCATOR,
                PID_MULTICAST_LOCATOR,
                PID_METATRAFFIC_MULTICAST_LOCATOR,
            )
        ]

        def resolve_locator_spec(spec: dict) -> list[bytes]:
            ltype = str(spec.get("type", "valid_port_a"))
            if ltype == "valid_port_a":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="127.0.0.1")]
            if ltype == "valid_port_b":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, port_b, ipv4="127.0.0.1")]
            if ltype == "valid_meta":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, p_meta, ipv4="127.0.0.1")]
            if ltype == "unreachable_blackhole":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, 59999, ipv4="10.254.254.1")]
            if ltype == "closed_loopback_icmp":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, 59997, ipv4="127.0.0.1")]
            if ltype == "self_target_meta":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, meta_uc, ipv4="127.0.0.1")]
            if ltype == "self_target_user":
                return [encode_rtps_locator(LOCATOR_KIND_UDPV4, user_uc, ipv4="127.0.0.1")]
            if ltype == "invalid_kinds_and_port0":
                return [
                    encode_rtps_locator(LOCATOR_KIND_INVALID, 0, ipv4="127.0.0.1"),
                    encode_rtps_locator(LOCATOR_KIND_RESERVED, 0, ipv4="0.0.0.0"),
                    encode_rtps_locator(LOCATOR_KIND_TCPV4, 0xFFFFFFFF, ipv4="127.0.0.1"),
                    encode_rtps_locator(0x7FFFFFFF, 7400, raw_addr=b"\xff" * 16),
                ]
            if ltype == "oversized_36_locators":
                return [
                    encode_rtps_locator(LOCATOR_KIND_UDPV4, 40000 + j, ipv4="127.0.0.1")
                    for j in range(36)
                ]
            if ltype == "wildcard_and_ipv6_dual":
                return [
                    encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="0.0.0.0"),
                    encode_rtps_locator(LOCATOR_KIND_UDPV6, port_a, ipv6="::"),
                    encode_rtps_locator(LOCATOR_KIND_UDPV6, port_a, ipv6="::ffff:127.0.0.1"),
                    encode_rtps_locator(LOCATOR_KIND_UDPV6, port_a, ipv6="::1"),
                    encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="127.0.0.1"),
                ]
            if ltype == "shm16_nonexistent_port":
                return [encode_rtps_locator(LOCATOR_KIND_SHM_FASTDDS, 59123, raw_addr=target_shm_addr)]
            if ltype == "shm16_self_port":
                sp_prt = target_shm_ports[0] if target_shm_ports else user_uc
                return [
                    encode_rtps_locator(LOCATOR_KIND_SHM_FASTDDS, sp_prt, raw_addr=target_shm_addr),
                    encode_rtps_locator(LOCATOR_KIND_SHM_LEGACY, 0, raw_addr=target_shm_addr),
                ]
            if ltype == "multihome_veth_dummy_lo":
                return [
                    encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="172.30.0.1"),
                    encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="10.200.0.2"),
                    encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="127.0.0.1"),
                ]
            return [encode_rtps_locator(LOCATOR_KIND_UDPV4, port_a, ipv4="127.0.0.1")]

        def record_send(sock_obj, pkt_bytes: bytes, dst_ip: str, dst_prt: int, label: str):
            try:
                sock_obj.sendto(pkt_bytes, (dst_ip, dst_prt))
                raw["wire_packet_count"] += 1
                raw["wire_receipts"].append({
                    "kind": label,
                    "dst_ip": dst_ip,
                    "dst_port": dst_prt,
                    "len": len(pkt_bytes),
                    "sha256": hashlib.sha256(pkt_bytes).hexdigest(),
                })
            except OSError as exc:
                raw["peer_errors"].append(f"send_{label}:{exc}")

        writer_sn_map = {}

        def next_writer_sn(pref_b, w_eid_b, explicit_sn=None):
            key = (pref_b, w_eid_b)
            if explicit_sn is not None:
                val = int(explicit_sn)
                writer_sn_map[key] = max(writer_sn_map.get(key, 0), val)
                return val
            val = writer_sn_map.get(key, 0) + 1
            writer_sn_map[key] = val
            return val

        for step_idx, step in enumerate(wire_steps):
            skind = str(step.get("kind") or "")
            p_slot = int(step.get("peer_slot", 1)) & 0xFF
            fake_pref = b"\x77\x66\x55\x44\x33\x22\x11\x00\x99\x88\x66" + bytes([p_slot])
            exp_sn = step.get("seq_num")

            if skind == "spdp_locator_announce":
                sn = next_writer_sn(fake_pref, ENTITY_SPDP_WRITER, exp_sn)
                sp = list(base_spdp_clean)
                sp.insert(0, (PID_PARTICIPANT_GUID, fake_pref + ENTITY_PARTICIPANT))
                meta_specs = list(step.get("meta_locators") or [{"type": "valid_meta"}])
                user_specs = list(step.get("user_locators") or [{"type": "valid_port_a"}])
                for ms in meta_specs:
                    for lb in resolve_locator_spec(ms):
                        sp.append((PID_METATRAFFIC_UNICAST_LOCATOR, lb))
                for us in user_specs:
                    for lb in resolve_locator_spec(us):
                        sp.append((PID_DEFAULT_UNICAST_LOCATOR, lb))
                if step.get("include_multicast_fuzz"):
                    sp.append((PID_METATRAFFIC_MULTICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, 0, ipv4="239.255.0.1")))
                    sp.append((PID_MULTICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, 65535, ipv4="255.255.255.255")))
                pkt = build_rtps_builtin_data_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=fake_pref,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=ENTITY_SPDP_READER,
                    writer_entity_id=ENTITY_SPDP_WRITER,
                    seq_num=sn,
                    pl_body=encode_parameter_list(sp),
                )
                record_send(s_meta, pkt, "127.0.0.1", spdp_mc, "SPDP_LOCATOR")
                record_send(s_meta, pkt, "127.0.0.1", meta_uc, "SPDP_LOCATOR_UC")
                time.sleep(float(step.get("sleep_after", 0.08)))

            elif skind == "sedp_reader_locator_chain":
                sn = next_writer_sn(fake_pref, ENTITY_SEDP_SUB_WRITER, exp_sn)
                r_eid = bytes.fromhex(str(step.get("reader_eid_hex", "00001204")))
                locs = []
                for ls in list(step.get("locators") or [{"type": "valid_port_a"}]):
                    locs.extend(resolve_locator_spec(ls))
                ep = [
                    (PID_ENDPOINT_GUID, fake_pref + r_eid),
                    (PID_PARTICIPANT_GUID, fake_pref + ENTITY_PARTICIPANT),
                    (PID_TOPIC_NAME, cdr_string_param(("rt" + out_topic).encode("utf-8"))),
                    (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                    (PID_RELIABILITY, struct.pack("<III", 2, 0, 0)),
                    (PID_DURABILITY, struct.pack("<I", 0)),
                ] + [(PID_UNICAST_LOCATOR, lb) for lb in locs]
                if step.get("datasharing_mode"):
                    dmode = str(step["datasharing_mode"])
                    if dmode == "huge_domain_count":
                        ep.append((PID_DATA_SHARING, encode_datasharing_pid(kind=1, shm_dir="/dev/shm", num_domains_override=0x7FFFFFFF)))
                    elif dmode == "traversal_shm_dir":
                        ep.append((PID_DATA_SHARING, encode_datasharing_pid(kind=1, shm_dir="/dev/shm/nonexistent_r2f_dir\x00bad")))
                    else:
                        ep.append((PID_DATA_SHARING, encode_datasharing_pid(kind=1, shm_dir="/dev/shm")))
                pkt = build_rtps_builtin_data_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=fake_pref,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=ENTITY_SEDP_SUB_READER,
                    writer_entity_id=ENTITY_SEDP_SUB_WRITER,
                    seq_num=sn,
                    pl_body=encode_parameter_list(ep),
                    append_heartbeat=True,
                    heartbeat_count=sn,
                )
                record_send(s_meta, pkt, "127.0.0.1", meta_uc, "SEDP_SUB_LOCATOR")
                wait_rx = float(step.get("measure_rx_sec", 0.0))
                if wait_rx > 0:
                    time.sleep(wait_rx)
                    tot_a, u_a = drain_udp_packets(s_rx_a)
                    tot_b, u_b = drain_udp_packets(s_rx_b)
                    tag = str(step.get("measure_tag", f"step_{step_idx}"))
                    obs[f"{tag}_port_a_rtps"] = tot_a
                    obs[f"{tag}_port_a_user"] = u_a
                    obs[f"{tag}_port_b_rtps"] = tot_b
                    obs[f"{tag}_port_b_user"] = u_b
                else:
                    time.sleep(float(step.get("sleep_after", 0.08)))

            elif skind == "sedp_writer_and_multihome_data":
                sn = next_writer_sn(fake_pref, ENTITY_SEDP_PUB_WRITER, exp_sn)
                is_be = bool(step.get("best_effort", False))
                w_eid = b"\x00\x00\x22\x03" if is_be else b"\x00\x00\x21\x03"
                t_name = ("rt" + (be_topic if is_be else rel_topic)).encode("utf-8")
                locs = []
                for ls in list(step.get("locators") or [{"type": "multihome_veth_dummy_lo"}]):
                    locs.extend(resolve_locator_spec(ls))
                ep = [
                    (PID_ENDPOINT_GUID, fake_pref + w_eid),
                    (PID_PARTICIPANT_GUID, fake_pref + ENTITY_PARTICIPANT),
                    (PID_TOPIC_NAME, cdr_string_param(t_name)),
                    (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                    (PID_RELIABILITY, struct.pack("<III", 1 if is_be else 2, 0, 0)),
                    (PID_DURABILITY, struct.pack("<I", 0)),
                ] + [(PID_UNICAST_LOCATOR, lb) for lb in locs]
                if step.get("datasharing_mode"):
                    ep.append((PID_DATA_SHARING, encode_datasharing_pid(kind=1, shm_dir="/dev/shm", num_domains_override=256)))
                pkt = build_rtps_builtin_data_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=fake_pref,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=ENTITY_SEDP_PUB_READER,
                    writer_entity_id=ENTITY_SEDP_PUB_WRITER,
                    seq_num=sn,
                    pl_body=encode_parameter_list(ep),
                    append_heartbeat=True,
                    heartbeat_count=sn,
                )
                record_send(s_meta, pkt, "127.0.0.1", meta_uc, "SEDP_PUB_LOCATOR")
                time.sleep(0.14)

                msg_tag = str(step.get("sample_tag", "MH_DUP_SN1" if step.get("send_duplicate_across_ifaces") else "WIRE_LOC_SAMPLE"))
                upkt = build_rtps_user_string_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=fake_pref,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=b"\x00\x00\x00\x00",
                    writer_entity_id=w_eid,
                    seq_num=1,
                    text=msg_tag,
                )
                record_send(s_rx_a, upkt, "127.0.0.1", user_uc, "USER_DATA_LO")
                if step.get("send_duplicate_across_ifaces"):
                    s_veth = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        s_veth.bind(("10.200.0.1", 0))
                        record_send(s_veth, upkt, "10.200.0.1", user_uc, "USER_DATA_VETH_SAME_SN")
                    except OSError:
                        pass
                    finally:
                        s_veth.close()
                time.sleep(float(step.get("sleep_after", 0.1)))

            elif skind == "info_src_reply_context":
                sn = next_writer_sn(fake_pref, b"HB_CTX", exp_sn)
                mode = str(step.get("mode", "valid_reply_ip4"))
                if mode == "valid_reply_ip4":
                    pre_sm = build_info_src_submsg(fake_pref) + build_info_reply_ip4_submsg(
                        "127.0.0.1", port_reply, multicast_ipv4="239.255.0.1", multicast_port=spdp_mc
                    )
                elif mode == "oversized_info_reply_count":
                    pre_sm = build_info_reply_submsg(
                        [encode_rtps_locator(LOCATOR_KIND_UDPV4, port_reply, ipv4="127.0.0.1")],
                        multicast_locators=[encode_rtps_locator(LOCATOR_KIND_UDPV4, spdp_mc, ipv4="239.255.0.1")],
                        num_unicast_override=0x7FFFFFFF,
                        num_multicast_override=0x7FFFFFFF,
                    )
                elif mode == "truncated_info_reply":
                    pre_sm = build_info_reply_submsg(
                        [encode_rtps_locator(LOCATOR_KIND_UDPV4, port_reply, ipv4="127.0.0.1")],
                        truncate_body_to=8,
                    )
                else:
                    pre_sm = build_info_src_submsg(spdp_tpl.guid_prefix, protocol_version=(9, 9), vendor_id=(0xFF, 0xFF))
                hb_body = (
                    ENTITY_SEDP_SUB_READER
                    + ENTITY_SEDP_SUB_WRITER
                    + _pack_seq_num(1, "<")
                    + _pack_seq_num(8, "<")
                    + struct.pack("<I", sn)
                )
                hb_sm = struct.pack("<BBH", SUBMSG_HEARTBEAT, FLAG_ENDIAN_LE, len(hb_body)) + hb_body
                pkt = spdp_tpl.header[:8] + fake_pref + pre_sm + hb_sm
                record_send(s_meta, pkt, "127.0.0.1", meta_uc, f"INFO_CONTEXT_{mode.upper()}")
                time.sleep(0.12)
                rep_tot, _ = drain_udp_packets(s_reply)
                obs["info_reply_redirected_rtps"] = obs.get("info_reply_redirected_rtps", 0) + rep_tot

            elif skind == "oversized_mtu_datagram":
                sz = int(step.get("payload_size", 65000))
                pad_tail = b"\x00" * max(0, sz - 64)
                pkt = spdp_tpl.header[:8] + fake_pref + pad_tail
                record_send(s_meta, pkt, "127.0.0.1", user_uc, "OVERSIZED_UDP_DATAGRAM")
                time.sleep(0.08)

        # Measure reflection / packet storm via /proc/net/snmp Udp OutDatagrams delta if requested
        if peer_cfg.get("measure_reflection_window"):
            def udp_out_dgrams() -> int:
                try:
                    lines = Path("/proc/net/snmp").read_text(encoding="utf-8").splitlines()
                    for i, ln in enumerate(lines):
                        if ln.startswith("Udp:") and i + 1 < len(lines) and lines[i + 1].startswith("Udp:"):
                            hdrs = ln.split()
                            vals = lines[i + 1].split()
                            if "OutDatagrams" in hdrs:
                                return int(vals[hdrs.index("OutDatagrams")])
                except Exception:
                    pass
                return 0

            u0 = udp_out_dgrams()
            time.sleep(0.45)
            u1 = udp_out_dgrams()
            obs["udp_out_datagrams_window_delta"] = max(0, u1 - u0)

        s_meta.close()
        s_rx_a.close()
        s_rx_b.close()
        s_reply.close()

    raw["shm_snapshot"]["peak"] = sorted(os.listdir("/dev/shm"))
    raw["proc_peak"] = read_proc_stats(tp.pid)

    for ep_p in extra_procs:
        try:
            ep_p.communicate(timeout=3.5)
        except subprocess.TimeoutExpired:
            kill_pgrp(ep_p)
    try:
        bp.communicate(timeout=4.5)
    except subprocess.TimeoutExpired:
        kill_pgrp(bp)
    try:
        t_out, t_err = tp.communicate(timeout=5.0)
    except subprocess.TimeoutExpired:
        raw["target_timed_out"] = True
        kill_pgrp(tp)
        t_out, t_err = "", "target_timed_out"

    t_ready, t_sum = parse_target_output(t_out)
    base_rx = list(t_sum.get("base_rx") or [])
    raw["target_ready"] = t_ready
    raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
    has_non_wire_stim = bool(
        peer_cfg.get("shm_abrupt_kill_burst")
        or peer_cfg.get("cft_mixed_shm_udp")
        or peer_cfg.get("cross_domain_probe")
    )
    wire_ok = (not wire_steps) or (raw["templates_captured"] and raw["wire_packet_count"] > 0)
    raw["stimulus_applied"] = bool(wire_ok and (raw["wire_packet_count"] > 0 or has_non_wire_stim) and not raw["peer_errors"])
    raw["target_rc"] = tp.returncode
    raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
    raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
    raw["target_summary"] = t_sum
    raw["transport_observations"] = obs

raw["shm_snapshot"]["post"] = sorted(os.listdir("/dev/shm"))
Path(out_raw_path).write_text(json.dumps(raw, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
"""


class TransportLocatorCarrier:
    """Isolated multi-interface + private /dev/shm external blackbox runtime carrier for S6."""

    carrier_id = "transport_locator_loopback"

    def accepts(self, scenario) -> bool:
        return getattr(scenario, "carrier", None) == self.carrier_id

    def apply(self, scenario, prepared: Mapping[str, Any], *, execution: Mapping[str, Any]) -> dict[str, Any]:
        out_dir = Path(execution["output_dir"]).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_path = out_dir / "s6_transport_raw.json"

        rmw = str(execution["rmw"])
        domain_id = int(execution.get("domain_id", 135))
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        target_dur = float(execution.get("target_duration_sec", 2.45))
        malloc_perturb = int(execution.get("malloc_perturb", 42))
        src_root = str(Path(__file__).resolve().parents[2])

        mut_spec = dict(prepared.get("mutation_spec") or {})
        needs_child_netns = str(mut_spec.get("transport_mode") or "") in (
            "localhost_range_isolation",
            "veth_link_flap",
        )

        driver_cfg = {
            "rmw": rmw,
            "domain_id": domain_id,
            "operator_id": prepared.get("operator_id", ""),
            "operator_chain": prepared.get("operator_chain", ""),
            "family": prepared.get("family", ""),
            "base_topic": prepared["base_topic"],
            "rel_topic": prepared["rel_topic"],
            "be_topic": prepared["be_topic"],
            "cft_topic": prepared["cft_topic"],
            "out_topic": prepared["out_topic"],
            "mutation_spec": mut_spec,
            "oracle_expectations": dict(prepared.get("oracle_expectations") or {}),
            "target_duration_sec": target_dur,
            "malloc_perturb": malloc_perturb,
            "target_script_source": _S6_TARGET_NODE_SCRIPT,
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s6_sbx_") as tdir:
            tpath = Path(tdir)
            cfg_file = tpath / "driver_cfg.json"
            drv_file = tpath / "sandbox_driver.py"
            cfg_file.write_text(json.dumps(driver_cfg, ensure_ascii=False), encoding="utf-8")
            drv_file.write_text(_S6_SANDBOX_DRIVER, encoding="utf-8")

            netns_setup = (
                "  unshare -n bash -c 'sleep 25' &\n"
                "  REM_PID=$!\n"
                "  sleep 0.12\n"
                "  ip link set veth1 netns $REM_PID\n"
                "  nsenter --net=/proc/$REM_PID/ns/net bash -c '"
                "ip link set lo up && ip addr add 10.200.0.2/24 dev veth1 && ip link set veth1 up'\n"
                f"  /usr/bin/python3 -c \"import json, pathlib, sys; p=pathlib.Path('{cfg_file}'); "
                "d=json.loads(p.read_text()); d['remote_netns_pid']=int(sys.argv[1]); p.write_text(json.dumps(d))\" \"$REM_PID\"\n"
                if needs_child_netns
                else (
                    "  ip addr add 10.200.0.2/24 dev veth1 || true\n"
                    "  ip link set veth1 up\n"
                )
            )
            cleanup_child = "  kill -9 $REM_PID 2>/dev/null || true\n" if needs_child_netns else ""

            shell_cmd = (
                "set -e\n"
                "mount -t tmpfs -o size=128M tmpfs /dev/shm\n"
                "ip link set lo up\n"
                "ip link set lo multicast on\n"
                "ip link add dummy0 type dummy && ip addr add 172.30.0.1/24 dev dummy0 && ip link set dummy0 up\n"
                "ip link add veth0 type veth peer name veth1\n"
                "ip addr add 10.200.0.1/24 dev veth0\n"
                "ip link set veth0 up\n"
                f"{netns_setup}"
                f"source '{ros_setup}'\n"
                f"/usr/bin/python3 '{drv_file}' '{src_root}' '{cfg_file}' '{raw_path}' || true\n"
                f"{cleanup_child}"
            )

            outer_to = False
            try:
                subprocess.run(
                    ["unshare", "-Urnm", "bash", "-c", shell_cmd],
                    capture_output=True,
                    text=True,
                    timeout=max(18.0, target_dur + 13.0),
                )
            except subprocess.TimeoutExpired:
                outer_to = True

        if raw_path.is_file():
            raw_data = json.loads(raw_path.read_text(encoding="utf-8"))
        else:
            raw_data = {
                "rmw": rmw,
                "domain_id": domain_id,
                "target_ready": False,
                "seed_ready": False,
                "stimulus_applied": False,
                "outer_timed_out": outer_to,
                "peer_errors": ["sandbox_raw_missing"],
            }
        if outer_to:
            raw_data["outer_timed_out"] = True

        raw_bytes = (json.dumps(raw_data, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "carrier_id": self.carrier_id,
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
            "raw": raw_data,
        }
