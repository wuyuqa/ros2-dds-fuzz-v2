"""Pure external/public blackbox OMG DDS QoS Policy, History x ResourceLimits & Keyed-Instance carrier for S2.

Strictly scoped to isolated local sandboxed QA inside ``unshare -Urnm``:
- Mounts a private ``128 MiB tmpfs`` on ``/dev/shm`` and enables ``lo`` multicast.
- Captures authentic SPDP and SEDP templates (preserving XTypes ``PID_TYPE_INFORMATION``
  and ROS 2 ``RIHS01_`` ``PID_USER_DATA`` so synthetic SEDP endpoints negotiate QoS
  identically across both Fast DDS and Cyclone DDS without type-metadata interference).
- Supports four declarative blackbox QoS & ResourceLimits test modes:
  1. ``standard_sedp_rxo_and_key_flood``: External SEDP RxO compatibility matrix
     (``PID_OWNERSHIP``, ``PID_PARTITION`` exact & wildcard ``fnmatch``,
     ``PID_DESTINATION_ORDER``, ``PID_PRESENTATION``, ``PID_LATENCY_BUDGET``,
     ``PID_LIFESPAN``, ``PID_TIME_BASED_FILTER``, malformed ``PID_HISTORY`` /
     ``PID_RESOURCE_LIMITS``, ``WRITER_WITH_KEY``/``READER_WITH_KEY`` entity mismatch,
     and ``2,048`` unique ``PID_KEY_HASH`` multi-instance flood).
  2. ``xml_resource_limits_and_ownership``: Public ROS 2 XML QoS profile overrides
     (``RMW_FASTRTPS_USE_QOS_FROM_XML=1`` + ``FASTRTPS_DEFAULT_PROFILES_FILE`` /
     ``CYCLONEDDS_URI``) testing OMG DDS §2.2.3.19 ``History`` x ``ResourceLimits``
     consistency (``max_samples < depth``, ``max_samples_per_instance < depth``),
     topic-specific profile merge, ``max_instances`` cap under ``PID_KEY_HASH`` flood,
     and ``EXCLUSIVE`` ``PID_OWNERSHIP_STRENGTH`` multi-writer takeover arbitration.
  3. ``history_retention_and_late_joiner``: ``KEEP_LAST(K)`` sliding-window retention,
     ``KEEP_ALL`` saturation & drain recovery, and same-RMW / cross-RMW
     ``TRANSIENT_LOCAL`` late-joiner exact ``depth`` retention conformance.
  4. ``cft_parameter_resource_bounds``: ``ContentFilteredTopic`` expression-parameter
     array capacity boundaries (``99``, ``100``, and ``105`` parameters across
     ``create_subscription``, ``set_content_filter``, and wire SEDP ``0x0035``).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Any, Mapping

from .rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_READER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_CONTENT_FILTER_PROPERTY,
    PID_DEFAULT_UNICAST_LOCATOR,
    PID_DURABILITY,
    PID_ENDPOINT_GUID,
    PID_KEY_HASH,
    PID_METATRAFFIC_UNICAST_LOCATOR,
    PID_OWNERSHIP,
    PID_PARTICIPANT_GUID,
    PID_RELIABILITY,
    PID_STATUS_INFO,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    PID_USER_DATA,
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
    FLAG_INLINE_QOS,
    FLAG_KEY_PRESENT,
    RTPS_MAGIC,
    SUBMSG_DATA,
    SUBMSG_HEARTBEAT,
    SUBMSG_INFO_DST,
    _FASTDDS_UDPV4_XML,
    _pack_seq_num,
    _signal_name,
    build_inline_qos,
)
from .transport_locator_carrier import LOCATOR_KIND_UDPV4, encode_rtps_locator

# Standard OMG DDSI-RTPS v2.3 QoS Parameter IDs
PID_TIME_BASED_FILTER = 0x0004
PID_OWNERSHIP_STRENGTH = 0x0006
PID_DURABILITY_SERVICE = 0x001E
PID_PRESENTATION = 0x0021
PID_DEADLINE = 0x0023
PID_DESTINATION_ORDER = 0x0025
PID_LATENCY_BUDGET = 0x0027
PID_PARTITION = 0x0029
PID_LIFESPAN = 0x002B
PID_UNICAST_LOCATOR = 0x002F
PID_MULTICAST_LOCATOR = 0x0030
PID_HISTORY = 0x0040
PID_RESOURCE_LIMITS = 0x0041
PID_TYPE_INFORMATION = 0x0075


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else (data + (b"\x00" * (4 - rem)))


def _cdr_str_unpadded(text: str) -> bytes:
    raw = text.encode("utf-8", errors="replace") + b"\x00"
    return struct.pack("<I", len(raw)) + raw


def encode_ownership_pid(kind: int = 0) -> bytes:
    """Encode PID_OWNERSHIP (0x001F): 0=SHARED, 1=EXCLUSIVE."""
    return struct.pack("<I", int(kind) & 0xFFFFFFFF)


def encode_ownership_strength_pid(strength: int = 0) -> bytes:
    """Encode PID_OWNERSHIP_STRENGTH (0x0006): int32 value."""
    return struct.pack("<i", int(strength))


def encode_destination_order_pid(kind: int = 0) -> bytes:
    """Encode PID_DESTINATION_ORDER (0x0025): 0=BY_RECEPTION_TIMESTAMP, 1=BY_SOURCE_TIMESTAMP."""
    return struct.pack("<I", int(kind) & 0xFFFFFFFF)


def encode_presentation_pid(
    access_scope: int = 0,
    *,
    coherent_access: bool = False,
    ordered_access: bool = False,
) -> bytes:
    """Encode PID_PRESENTATION (0x0021): scope (0=INSTANCE,1=TOPIC,2=GROUP) + 2 bools + 2B pad."""
    return struct.pack(
        "<IBBxx",
        int(access_scope) & 0xFFFFFFFF,
        1 if coherent_access else 0,
        1 if ordered_access else 0,
    )


def encode_duration_pid(seconds: int, fraction: int = 0) -> bytes:
    """Encode RTPS Duration_t (<iI) for LatencyBudget, Lifespan, Deadline, or TimeBasedFilter."""
    return struct.pack("<iI", int(seconds), int(fraction) & 0xFFFFFFFF)


def encode_history_pid(kind: int = 0, depth: int = 1, *, truncate_to: int | None = None) -> bytes:
    """Encode PID_HISTORY (0x0040): kind (0=KEEP_LAST, 1=KEEP_ALL) + int32 depth."""
    raw = struct.pack("<Ii", int(kind) & 0xFFFFFFFF, int(depth))
    if truncate_to is not None and truncate_to >= 0:
        raw = pad4(raw[:truncate_to])
    return raw


def encode_resource_limits_pid(
    max_samples: int = -1,
    max_instances: int = -1,
    max_samples_per_instance: int = -1,
    *,
    truncate_to: int | None = None,
) -> bytes:
    """Encode PID_RESOURCE_LIMITS (0x0041): 3 x int32 (-1 = LENGTH_UNLIMITED)."""
    raw = struct.pack("<iii", int(max_samples), int(max_instances), int(max_samples_per_instance))
    if truncate_to is not None and truncate_to >= 0:
        raw = pad4(raw[:truncate_to])
    return raw


def encode_durability_service_pid(
    *,
    cleanup_delay_sec: int = 0,
    history_kind: int = 0,
    history_depth: int = 10,
    max_samples: int = 100,
    max_instances: int = 10,
    max_samples_per_instance: int = 100,
) -> bytes:
    """Encode PID_DURABILITY_SERVICE (0x001E): Duration_t + HistoryKind + 4 x int32."""
    return struct.pack(
        "<iIIiiii",
        int(cleanup_delay_sec),
        0,
        int(history_kind) & 0xFFFFFFFF,
        int(history_depth),
        int(max_samples),
        int(max_instances),
        int(max_samples_per_instance),
    )


def encode_partition_pid(
    partitions: list[str],
    *,
    declared_count_override: int | None = None,
) -> bytes:
    """Encode PID_PARTITION (0x0029): CDR sequence<string> with 4-byte string alignment."""
    cnt = len(partitions) if declared_count_override is None else (int(declared_count_override) & 0xFFFFFFFF)
    buf = bytearray(struct.pack("<I", cnt))
    for item in partitions:
        if len(buf) % 4:
            buf.extend(b"\x00" * (4 - (len(buf) % 4)))
        buf.extend(_cdr_str_unpadded(item))
    return pad4(bytes(buf))


def encode_cft_property_pid(
    cft_name: str,
    related_topic: str,
    filter_class: str,
    filter_expr: str,
    expr_params: list[str],
    *,
    declared_param_count_override: int | None = None,
) -> bytes:
    """Encode PID_CONTENT_FILTER_PROPERTY (0x0035) supporting >100 expression_parameters."""
    buf = bytearray()
    for field_s in (cft_name, related_topic, filter_class, filter_expr):
        if len(buf) % 4:
            buf.extend(b"\x00" * (4 - (len(buf) % 4)))
        buf.extend(_cdr_str_unpadded(field_s))
    if len(buf) % 4:
        buf.extend(b"\x00" * (4 - (len(buf) % 4)))
    cnt = len(expr_params) if declared_param_count_override is None else (int(declared_param_count_override) & 0xFFFFFFFF)
    buf.extend(struct.pack("<I", cnt))
    for param in expr_params:
        if len(buf) % 4:
            buf.extend(b"\x00" * (4 - (len(buf) % 4)))
        buf.extend(_cdr_str_unpadded(param))
    return pad4(bytes(buf))


def build_keyed_or_user_data_packet(
    *,
    protocol_header_prefix: bytes,
    sender_guid_prefix: bytes,
    dest_guid_prefix: bytes,
    reader_entity_id: bytes,
    writer_entity_id: bytes,
    seq_num: int,
    text: str | None = "SAMPLE",
    key_hash: bytes | None = None,
    status_info_flags: int | None = None,
    key_only_flag: bool = False,
    append_heartbeat: bool = True,
) -> bytes:
    """Build RTPS DATA submessage with optional PID_KEY_HASH (0x0070) & PID_STATUS_INFO (0x0071)."""
    iqos_items: list[tuple[int, bytes]] = []
    if key_hash is not None:
        iqos_items.append((PID_KEY_HASH, bytes(key_hash).ljust(16, b"\x00")[:16]))
    if status_info_flags is not None:
        iqos_items.append((PID_STATUS_INFO, struct.pack(">I", int(status_info_flags) & 0xFFFFFFFF)))
    iqos = build_inline_qos(iqos_items) if iqos_items else b""

    fl = FLAG_ENDIAN_LE | (FLAG_INLINE_QOS if iqos else 0)
    if key_only_flag:
        fl |= FLAG_KEY_PRESENT
    elif text is not None:
        fl |= FLAG_DATA_PRESENT

    ser = b""
    if text is not None or key_only_flag:
        raw_s = (text or "").encode("utf-8", errors="replace") + b"\x00"
        ser = pad4(ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", len(raw_s)) + raw_s)

    body = (
        struct.pack("<HH", 0, 16)
        + reader_entity_id[:4]
        + writer_entity_id[:4]
        + _pack_seq_num(seq_num, "<")
        + iqos
        + ser
    )
    data_sm = struct.pack("<BBH", SUBMSG_DATA, fl, len(body)) + body
    info_dst = struct.pack("<BBH", SUBMSG_INFO_DST, FLAG_ENDIAN_LE, 12) + dest_guid_prefix[:12]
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
    return protocol_header_prefix[:8] + sender_guid_prefix[:12] + info_dst + data_sm + hb_sm


_S2_TARGET_NODE_SCRIPT = r"""
import json
import sys
import time

import rclpy
from rclpy.duration import Duration
from rclpy.event_handler import PublisherEventCallbacks, SubscriptionEventCallbacks
from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
from std_msgs.msg import String

cfg = json.loads(sys.argv[1])
base_topic = cfg["base_topic"]
test_topic = cfg["test_topic"]
out_topic = cfg["out_topic"]
duration = float(cfg.get("duration_sec", 2.45))

sub_rel = ReliabilityPolicy.BEST_EFFORT if cfg.get("sub_best_effort") else ReliabilityPolicy.RELIABLE
sub_dur = DurabilityPolicy.TRANSIENT_LOCAL if cfg.get("sub_transient_local") else DurabilityPolicy.VOLATILE
sub_hist = HistoryPolicy.KEEP_ALL if cfg.get("sub_keep_all") else HistoryPolicy.KEEP_LAST
sub_depth = int(cfg.get("sub_depth", 20))

summary = {
    "base_rx": [],
    "test_rx": [],
    "test_rx_count": 0,
    "out_published": 0,
    "sub_matched": [],
    "pub_matched": [],
    "sub_incompat_qos": [],
    "pub_incompat_qos": [],
    "unhandled_errors": [],
    "graph_snapshot": {"topic_count": 0, "test_pubs": 0, "graph_errors": []},
}

rclpy.init()
node = rclpy.create_node("s2_target")

qos_base = QoSProfile(
    history=HistoryPolicy.KEEP_LAST,
    depth=20,
    reliability=ReliabilityPolicy.RELIABLE,
    durability=DurabilityPolicy.VOLATILE,
)
qos_test = QoSProfile(
    history=sub_hist,
    depth=sub_depth,
    reliability=sub_rel,
    durability=sub_dur,
)
if cfg.get("sub_lifespan_ms"):
    qos_test.lifespan = Duration(nanoseconds=int(cfg["sub_lifespan_ms"]) * 1_000_000)

sub_base = node.create_subscription(String, base_topic, lambda m: summary["base_rx"].append(m.data[:64]), qos_base)

sub_cb = SubscriptionEventCallbacks(
    matched=lambda e: summary["sub_matched"].append([int(e.total_count), int(e.current_count)]),
    incompatible_qos=lambda e: summary["sub_incompat_qos"].append([int(e.total_count), int(e.last_policy_kind)]),
)


def _on_test(msg):
    summary["test_rx_count"] += 1
    if len(summary["test_rx"]) < 60:
        summary["test_rx"].append(msg.data[:64])


sub_test = node.create_subscription(String, test_topic, _on_test, qos_test, event_callbacks=sub_cb)

pub_cb = PublisherEventCallbacks(
    matched=lambda e: summary["pub_matched"].append([int(e.total_count), int(e.current_count)]),
    incompatible_qos=lambda e: summary["pub_incompat_qos"].append([int(e.total_count), int(e.last_policy_kind)]),
)
pub_out = node.create_publisher(String, out_topic, qos_base, event_callbacks=pub_cb)
print("TARGET_READY=1", flush=True)

t0 = time.monotonic()
next_pub = t0 + 0.04
seq = 0
while (time.monotonic() - t0) < duration:
    now = time.monotonic()
    if now >= next_pub:
        m = String()
        m.data = f"OUT_{seq}"
        try:
            pub_out.publish(m)
            summary["out_published"] += 1
            seq += 1
        except Exception as exc:
            summary["unhandled_errors"].append(f"pub_out:{type(exc).__name__}:{exc}")
        next_pub = now + 0.055
    try:
        rclpy.spin_once(node, timeout_sec=0.025)
    except Exception as exc:
        summary["unhandled_errors"].append(f"spin:{type(exc).__name__}:{exc}")

try:
    summary["graph_snapshot"]["topic_count"] = len(node.get_topic_names_and_types())
    summary["graph_snapshot"]["test_pubs"] = len(node.get_publishers_info_by_topic(test_topic))
except Exception as exc:
    summary["graph_snapshot"]["graph_errors"].append(f"{type(exc).__name__}:{exc}")

print("TARGET_SUMMARY=" + json.dumps(summary, ensure_ascii=False), flush=True)
try:
    node.destroy_node()
    rclpy.shutdown()
except Exception:
    pass
"""

_S2_SANDBOX_DRIVER = r"""from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

src_root = sys.argv[1]
cfg_path = sys.argv[2]
out_raw_path = sys.argv[3]
sys.path.insert(0, src_root)

from r2f.runtime.qos_resource_carrier import (
    PID_CONTENT_FILTER_PROPERTY,
    PID_DEADLINE,
    PID_DESTINATION_ORDER,
    PID_DURABILITY_SERVICE,
    PID_HISTORY,
    PID_LATENCY_BUDGET,
    PID_LIFESPAN,
    PID_MULTICAST_LOCATOR,
    PID_OWNERSHIP_STRENGTH,
    PID_PARTITION,
    PID_PRESENTATION,
    PID_RESOURCE_LIMITS,
    PID_TIME_BASED_FILTER,
    PID_TYPE_INFORMATION,
    PID_UNICAST_LOCATOR,
    build_keyed_or_user_data_packet,
    encode_cft_property_pid,
    encode_destination_order_pid,
    encode_durability_service_pid,
    encode_duration_pid,
    encode_history_pid,
    encode_ownership_pid,
    encode_ownership_strength_pid,
    encode_partition_pid,
    encode_presentation_pid,
    encode_resource_limits_pid,
)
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
    PID_OWNERSHIP,
    PID_PARTICIPANT_GUID,
    PID_RELIABILITY,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    PID_USER_DATA,
    build_rtps_builtin_data_packet,
    cdr_string_param,
    encode_parameter_list,
    extract_metatraffic_unicast_port,
    parse_rtps_builtin_packet,
)
from r2f.runtime.rtps_wire_carrier import (
    RTPS_MAGIC,
    _FASTDDS_UDPV4_XML,
    _signal_name,
)
from r2f.runtime.transport_locator_carrier import LOCATOR_KIND_UDPV4, encode_rtps_locator

cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
rmw = cfg["rmw"]
peer_rmw = cfg.get("peer_rmw") or rmw
domain_id = int(cfg["domain_id"])
mut = dict(cfg.get("mutation_spec") or {})
qos_mode = str(mut.get("qos_mode") or "standard_sedp_rxo_and_key_flood")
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
            os.killpg(proc.pid, 9)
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


def make_env(use_rmw: str, dom: int, *, custom_fast_xml: str | None = None, use_xml_qos: bool = False, cyc_xml: str | None = None) -> dict:
    env = os.environ.copy()
    env["RMW_IMPLEMENTATION"] = use_rmw
    env["ROS_DOMAIN_ID"] = str(dom)
    env["PYTHONUNBUFFERED"] = "1"
    if malloc_perturb:
        env["MALLOC_PERTURB_"] = str(int(malloc_perturb) & 0xFF)
    env.pop("ROS_DISCOVERY_SERVER", None)
    env.pop("ROS_AUTOMATIC_DISCOVERY_RANGE", None)
    if use_rmw == "rmw_fastrtps_cpp":
        if custom_fast_xml:
            env["FASTRTPS_DEFAULT_PROFILES_FILE"] = custom_fast_xml
        else:
            p = Path("/tmp/s2_fast_udp.xml")
            p.write_text(_FASTDDS_UDPV4_XML, encoding="utf-8")
            env["FASTRTPS_DEFAULT_PROFILES_FILE"] = str(p)
        if use_xml_qos:
            env["RMW_FASTRTPS_USE_QOS_FROM_XML"] = "1"
        else:
            env.pop("RMW_FASTRTPS_USE_QOS_FROM_XML", None)
    elif use_rmw == "rmw_cyclonedds_cpp":
        env.pop("FASTRTPS_DEFAULT_PROFILES_FILE", None)
        env.pop("RMW_FASTRTPS_USE_QOS_FROM_XML", None)
        if cyc_xml:
            env["CYCLONEDDS_URI"] = cyc_xml
        else:
            env.pop("CYCLONEDDS_URI", None)
    return env


def extract_sedp_topic_and_eid(params):
    tname = ""
    eid = b"\x00\x00\x00\x00"
    for pid, val in params:
        if pid == PID_TOPIC_NAME and len(val) >= 5:
            slen = struct.unpack("<I", val[:4])[0]
            tname = val[4 : 4 + max(0, slen - 1)].decode("utf-8", errors="ignore")
        elif pid == PID_ENDPOINT_GUID and len(val) >= 16:
            eid = val[12:16]
    return tname, eid


raw = {
    "rmw": rmw,
    "peer_rmw": peer_rmw,
    "domain_id": domain_id,
    "operator_id": cfg.get("operator_id", ""),
    "operator_chain": cfg.get("operator_chain", ""),
    "family": cfg.get("family", ""),
    "qos_mode": qos_mode,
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
    "qos_observations": {},
    "proc_pre": {"VmRSS": 0, "VmSize": 0, "fd_count": 0},
    "proc_peak": {"VmRSS": 0, "VmSize": 0, "fd_count": 0},
}

base_topic = cfg["base_topic"]
test_topic = cfg["test_topic"]
out_topic = cfg["out_topic"]

target_script_path = Path("/tmp/s2_target_node.py")
target_script_path.write_text(cfg["target_script_source"], encoding="utf-8")

# ============================================================================
# MODE A: cft_parameter_resource_bounds (API & dynamic set_content_filter >100 params)
# ============================================================================
if qos_mode == "cft_parameter_resource_bounds":
    param_counts = list(peer_cfg.get("param_counts") or [99, 100, 105])
    test_dynamic_set = bool(peer_cfg.get("test_dynamic_set", True))
    cft_drv = r'''
import json, rclpy, sys, time
from rclpy.qos import QoSProfile, ReliabilityPolicy
from rclpy.subscription_content_filter_options import ContentFilterOptions
from std_msgs.msg import String

cfg = json.loads(sys.argv[1])
rclpy.init()
node = rclpy.create_node("s2_cft_param_target")
print("TARGET_READY=1", flush=True)
q = QoSProfile(depth=20, reliability=ReliabilityPolicy.RELIABLE)
base_rx = []; cft_rx = []
sub_b = node.create_subscription(String, cfg["base_topic"], lambda m: base_rx.append(m.data), q)

results = []
for cnt in cfg["param_counts"]:
    params = [f"'V_{i}'" for i in range(int(cnt))]
    params[0] = "'MATCH_OK'"
    entry = {"param_count": int(cnt), "expect_reject": int(cnt) > 100}
    try:
        opts = ContentFilterOptions(filter_expression="data = %0", expression_parameters=params)
        s = node.create_subscription(String, f"{cfg['test_topic']}_{cnt}", lambda m: cft_rx.append(m.data), q, content_filter_options=opts)
        entry["create_accepted"] = True
        entry["is_cft_enabled"] = bool(s.is_cft_enabled)
        node.destroy_subscription(s)
    except Exception as exc:
        entry["create_accepted"] = False
        entry["create_err"] = f"{type(exc).__name__}:{exc}"
    results.append(entry)

dyn_entry = {}
if cfg.get("test_dynamic_set"):
    opts_init = ContentFilterOptions(filter_expression="data = %0", expression_parameters=["'ALLOW_DYN'"])
    s_dyn = node.create_subscription(String, cfg["test_topic"], lambda m: cft_rx.append(m.data), q, content_filter_options=opts_init)
    try:
        s_dyn.set_content_filter("data = %0", [f"'P_{i}'" for i in range(105)])
        dyn_entry["set_105_accepted"] = True
    except Exception as exc:
        dyn_entry["set_105_accepted"] = False
        dyn_entry["set_105_err"] = f"{type(exc).__name__}:{exc}"

t0 = time.monotonic()
while time.monotonic() - t0 < 1.35:
    rclpy.spin_once(node, timeout_sec=0.03)

out = {
    "base_rx": base_rx,
    "test_rx": cft_rx,
    "test_rx_count": len(cft_rx),
    "cft_param_results": results,
    "cft_dynamic_105": dyn_entry,
    "unhandled_errors": [],
    "graph_snapshot": {"graph_errors": []},
}
print("TARGET_SUMMARY=" + json.dumps(out), flush=True)
node.destroy_node()
rclpy.shutdown()
'''
    cft_script = Path("/tmp/s2_cft_bounds.py")
    cft_script.write_text(cft_drv, encoding="utf-8")
    t_env = make_env(rmw, domain_id)
    tp = subprocess.Popen(
        [
            "/usr/bin/python3",
            str(cft_script),
            json.dumps({
                "base_topic": base_topic,
                "test_topic": test_topic,
                "param_counts": param_counts,
                "test_dynamic_set": test_dynamic_set,
            }),
        ],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    time.sleep(0.2)
    raw["proc_pre"] = read_proc_stats(tp.pid)

    p_code = (
        "import rclpy, sys, time\n"
        "from std_msgs.msg import String\n"
        "bt, tt = sys.argv[1], sys.argv[2]\n"
        "rclpy.init()\n"
        "n = rclpy.create_node('s2_cft_peer')\n"
        "pb = n.create_publisher(String, bt, 10)\n"
        "pt = n.create_publisher(String, tt, 10)\n"
        "for i in range(4):\n"
        "    m = String(); m.data = f'SEED_{i}'; pb.publish(m)\n"
        "    mt = String(); mt.data = 'ALLOW_DYN'; pt.publish(mt)\n"
        "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.06)\n"
        "for i in range(4):\n"
        "    m = String(); m.data = f'HEALTH_{i}'; pb.publish(m)\n"
        "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.06)\n"
        "n.destroy_node(); rclpy.shutdown()\n"
    )
    pp = subprocess.Popen(["/usr/bin/python3", "-c", p_code, base_topic, test_topic], env=t_env, start_new_session=True)
    raw["proc_peak"] = read_proc_stats(tp.pid)
    try:
        pp.communicate(timeout=3.5)
    except subprocess.TimeoutExpired:
        kill_pgrp(pp)
    try:
        t_out, t_err = tp.communicate(timeout=4.5)
    except subprocess.TimeoutExpired:
        raw["target_timed_out"] = True
        kill_pgrp(tp)
        t_out, t_err = "", "target_timed_out"

    t_ready, t_sum = parse_target_output(t_out)
    base_rx = list(t_sum.get("base_rx") or [])
    raw["target_ready"] = t_ready
    raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
    raw["stimulus_applied"] = bool(t_sum.get("cft_param_results"))
    raw["target_rc"] = tp.returncode
    raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
    raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
    raw["target_summary"] = t_sum
    raw["qos_observations"] = {
        "cft_param_results": t_sum.get("cft_param_results", []),
        "cft_dynamic_105": t_sum.get("cft_dynamic_105", {}),
    }

# ============================================================================
# MODE B: history_retention_and_late_joiner (KEEP_LAST / KEEP_ALL / TRANSIENT_LOCAL)
# ============================================================================
elif qos_mode == "history_retention_and_late_joiner":
    submode = str(peer_cfg.get("submode") or "transient_local_late_joiner")
    decl_depth = int(peer_cfg.get("depth", 5))
    pub_total = int(peer_cfg.get("publish_total", 18))

    pub_env = make_env(peer_rmw, domain_id)
    sub_env = make_env(rmw, domain_id)

    if submode in ("transient_local_late_joiner", "cross_rmw_transient_local"):
        is_xrmw_tl = (submode == "cross_rmw_transient_local" or peer_rmw != rmw)
        pub_spin_dur = 4.25 if is_xrmw_tl else 2.9
        sub_spin_dur = 3.65 if is_xrmw_tl else 2.45
        # Publisher writes pub_total samples into TRANSIENT_LOCAL KEEP_LAST(decl_depth), then late-joining target_node subscribes!
        tl_pub_code = (
            "import rclpy, sys, time\n"
            "from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy\n"
            "from std_msgs.msg import String\n"
            "bt, tt, depth, cnt, wdur = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])\n"
            "rclpy.init()\n"
            "n = rclpy.create_node('s2_tl_writer')\n"
            "q_tl = QoSProfile(history=HistoryPolicy.KEEP_LAST, depth=depth, reliability=ReliabilityPolicy.RELIABLE, durability=DurabilityPolicy.TRANSIENT_LOCAL)\n"
            "q_b = QoSProfile(history=HistoryPolicy.KEEP_LAST, depth=20, reliability=ReliabilityPolicy.RELIABLE, durability=DurabilityPolicy.VOLATILE)\n"
            "pt = n.create_publisher(String, tt, q_tl)\n"
            "pb = n.create_publisher(String, bt, q_b)\n"
            "for i in range(cnt):\n"
            "    m = String(); m.data = f'TL_{i}'; pt.publish(m)\n"
            "t0 = time.monotonic(); sent_seed = False; sent_health = False\n"
            "while time.monotonic() - t0 < wdur:\n"
            "    el = time.monotonic() - t0\n"
            "    if el >= 0.45 and not sent_seed:\n"
            "        for j in range(3):\n"
            "            mb = String(); mb.data = f'SEED_{j}'; pb.publish(mb)\n"
            "        sent_seed = True\n"
            "    if el >= (wdur - 1.15) and not sent_health:\n"
            "        for j in range(4):\n"
            "            mb = String(); mb.data = f'HEALTH_{j}'; pb.publish(mb)\n"
            "        sent_health = True\n"
            "    rclpy.spin_once(n, timeout_sec=0.03)\n"
            "n.destroy_node(); rclpy.shutdown()\n"
        )
        pp = subprocess.Popen(
            ["/usr/bin/python3", "-c", tl_pub_code, base_topic, test_topic, str(decl_depth), str(pub_total), str(pub_spin_dur)],
            env=pub_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        time.sleep(0.32)
        t_arg = json.dumps({
            "base_topic": base_topic,
            "test_topic": test_topic,
            "out_topic": out_topic,
            "duration_sec": sub_spin_dur,
            "sub_transient_local": True,
            "sub_depth": decl_depth,
        })
        tp = subprocess.Popen(
            ["/usr/bin/python3", str(target_script_path), t_arg],
            env=sub_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        time.sleep(0.2)
        raw["proc_pre"] = read_proc_stats(tp.pid)
        time.sleep(0.8)
        raw["proc_peak"] = read_proc_stats(tp.pid)
        try:
            t_out, t_err = tp.communicate(timeout=5.8)
        except subprocess.TimeoutExpired:
            raw["target_timed_out"] = True
            kill_pgrp(tp)
            t_out, t_err = "", "target_timed_out"
        try:
            pp.communicate(timeout=3.0)
        except subprocess.TimeoutExpired:
            kill_pgrp(pp)

        t_ready, t_sum = parse_target_output(t_out)
        base_rx = list(t_sum.get("base_rx") or [])
        tl_rx = [x for x in (t_sum.get("test_rx") or []) if str(x).startswith("TL_")]
        expected_tail = [f"TL_{i}" for i in range(max(0, pub_total - decl_depth), pub_total)]
        raw["target_ready"] = t_ready
        raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
        raw["stimulus_applied"] = True
        raw["target_rc"] = tp.returncode
        raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
        raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
        raw["target_summary"] = t_sum
        raw["qos_observations"] = {
            "submode": submode,
            "declared_depth": decl_depth,
            "published_total": pub_total,
            "expected_tail": expected_tail,
            "actual_tl_rx": tl_rx,
            "exact_tail_matched": (tl_rx == expected_tail),
        }

    else:
        # KEEP_ALL saturation & drain recovery OR KEEP_LAST live burst window
        is_keep_all = (submode == "keep_all_saturation_drain")
        t_arg = json.dumps({
            "base_topic": base_topic,
            "test_topic": test_topic,
            "out_topic": out_topic,
            "duration_sec": 2.45,
            "sub_keep_all": is_keep_all,
            "sub_depth": decl_depth,
        })
        tp = subprocess.Popen(
            ["/usr/bin/python3", str(target_script_path), t_arg],
            env=sub_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        time.sleep(0.3)
        raw["proc_pre"] = read_proc_stats(tp.pid)
        burst_code = (
            "import rclpy, sys, time\n"
            "from rclpy.qos import HistoryPolicy, QoSProfile, ReliabilityPolicy\n"
            "from std_msgs.msg import String\n"
            "bt, tt, cnt, ka = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]=='1'\n"
            "rclpy.init()\n"
            "n = rclpy.create_node('s2_burst_w')\n"
            "qb = QoSProfile(depth=20, reliability=ReliabilityPolicy.RELIABLE)\n"
            "qt = QoSProfile(history=HistoryPolicy.KEEP_ALL if ka else HistoryPolicy.KEEP_LAST, depth=20, reliability=ReliabilityPolicy.RELIABLE)\n"
            "pb = n.create_publisher(String, bt, qb); pt = n.create_publisher(String, tt, qt)\n"
            "for j in range(3):\n"
            "    mb = String(); mb.data = f'SEED_{j}'; pb.publish(mb)\n"
            "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.05)\n"
            "for i in range(cnt):\n"
            "    m = String(); m.data = f'BURST_{i}'; pt.publish(m)\n"
            "    if i % 6 == 0: rclpy.spin_once(n, timeout_sec=0.01)\n"
            "time.sleep(0.45)\n"
            "for j in range(4):\n"
            "    mb = String(); mb.data = f'HEALTH_{j}'; pb.publish(mb)\n"
            "    rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.05)\n"
            "n.destroy_node(); rclpy.shutdown()\n"
        )
        bp = subprocess.Popen(
            ["/usr/bin/python3", "-c", burst_code, base_topic, test_topic, str(pub_total), "1" if is_keep_all else "0"],
            env=pub_env,
            start_new_session=True,
        )
        time.sleep(0.6)
        raw["proc_peak"] = read_proc_stats(tp.pid)
        try:
            bp.communicate(timeout=3.5)
        except subprocess.TimeoutExpired:
            kill_pgrp(bp)
        try:
            t_out, t_err = tp.communicate(timeout=5.8)
        except subprocess.TimeoutExpired:
            raw["target_timed_out"] = True
            kill_pgrp(tp)
            t_out, t_err = "", "target_timed_out"

        t_ready, t_sum = parse_target_output(t_out)
        base_rx = list(t_sum.get("base_rx") or [])
        rx_cnt = int(t_sum.get("test_rx_count", 0))
        raw["target_ready"] = t_ready
        raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
        raw["stimulus_applied"] = True
        raw["target_rc"] = tp.returncode
        raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
        raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
        raw["target_summary"] = t_sum
        raw["qos_observations"] = {
            "submode": submode,
            "declared_depth": decl_depth,
            "published_total": pub_total,
            "received_count": rx_cnt,
        }

# ============================================================================
# MODE C: xml_resource_limits_and_ownership (Public XML ResourceLimits & EXCLUSIVE)
# ============================================================================
elif qos_mode == "xml_resource_limits_and_ownership":
    xml_submode = str(peer_cfg.get("xml_submode") or "inconsistent_depth_vs_max_samples")

    if xml_submode == "inconsistent_depth_vs_max_samples":
        # Public XML specifies max_samples=4, max_samples_per_instance=3 while ROS 2 node requests KEEP_LAST(depth=12, TRANSIENT_LOCAL)
        fast_xml_path = "/tmp/s2_xml_incons.xml"
        Path(fast_xml_path).write_text(
            '<?xml version="1.0" encoding="UTF-8" ?>\n'
            '<dds xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">\n'
            '  <profiles>\n'
            '    <transport_descriptors>\n'
            '      <transport_descriptor><transport_id>udp_lo</transport_id><type>UDPv4</type>'
            '      <interfaceWhiteList><address>127.0.0.1</address></interfaceWhiteList></transport_descriptor>\n'
            '    </transport_descriptors>\n'
            '    <participant profile_name="p_def" is_default_profile="true">\n'
            '      <rtps><userTransports><transport_id>udp_lo</transport_id></userTransports>'
            '      <useBuiltinTransports>false</useBuiltinTransports></rtps>\n'
            '    </participant>\n'
            '    <data_writer profile_name="default publisher profile" is_default_profile="true">\n'
            '      <topic>\n'
            '        <historyQos><kind>KEEP_LAST</kind><depth>20</depth></historyQos>\n'
            '        <resourceLimitsQos><max_samples>4</max_samples><max_instances>1</max_instances>'
            '        <max_samples_per_instance>3</max_samples_per_instance><allocated_samples>4</allocated_samples></resourceLimitsQos>\n'
            '      </topic>\n'
            '    </data_writer>\n'
            '    <data_reader profile_name="default subscriber profile" is_default_profile="true">\n'
            '      <topic>\n'
            '        <historyQos><kind>KEEP_LAST</kind><depth>20</depth></historyQos>\n'
            '        <resourceLimitsQos><max_samples>4</max_samples><max_instances>1</max_instances>'
            '        <max_samples_per_instance>3</max_samples_per_instance><allocated_samples>4</allocated_samples></resourceLimitsQos>\n'
            '      </topic>\n'
            '    </data_reader>\n'
            '  </profiles>\n'
            '</dds>\n',
            encoding="utf-8",
        )
        t_env = make_env(rmw, domain_id, custom_fast_xml=fast_xml_path, use_xml_qos=True)
        incons_drv = r'''
import json, rclpy, sys, time
from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
from std_msgs.msg import String

bt, tt = sys.argv[1], sys.argv[2]
rclpy.init()
node = rclpy.create_node("s2_xml_incons_target")
print("TARGET_READY=1", flush=True)
qb = QoSProfile(depth=10, reliability=ReliabilityPolicy.RELIABLE)
base_rx = []
sb = node.create_subscription(String, bt, lambda m: base_rx.append(m.data), qb)
pb = node.create_publisher(String, bt, qb)
for i in range(3):
    mb = String(); mb.data = f"SEED_{i}"; pb.publish(mb)

q_tl = QoSProfile(
    history=HistoryPolicy.KEEP_LAST,
    depth=12,
    reliability=ReliabilityPolicy.RELIABLE,
    durability=DurabilityPolicy.TRANSIENT_LOCAL,
)
tl_rx = []
rejected_cleanly = False
reject_err = ""
try:
    pt = node.create_publisher(String, tt, q_tl)
    for i in range(12):
        m = String(); m.data = f"TL_{i}"; pt.publish(m)
    time.sleep(0.08)
    st = node.create_subscription(String, tt, lambda m: tl_rx.append(m.data), q_tl)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 0.85:
        rclpy.spin_once(node, timeout_sec=0.03)
except Exception as exc:
    rejected_cleanly = True
    reject_err = f"{type(exc).__name__}:{exc}"

for i in range(3):
    mb = String(); mb.data = f"HEALTH_{i}"; pb.publish(mb)
    rclpy.spin_once(node, timeout_sec=0.03)

out = {
    "base_rx": base_rx,
    "test_rx": tl_rx,
    "test_rx_count": len(tl_rx),
    "inconsistent_qos_rejected_cleanly": rejected_cleanly,
    "inconsistent_qos_reject_err": reject_err,
    "declared_tl_depth": 12,
    "xml_max_samples_per_instance": 3,
    "unhandled_errors": [],
    "graph_snapshot": {"graph_errors": []},
}
print("TARGET_SUMMARY=" + json.dumps(out), flush=True)
node.destroy_node()
rclpy.shutdown()
'''
        p_scr = Path("/tmp/s2_xml_incons_drv.py")
        p_scr.write_text(incons_drv, encoding="utf-8")
        tp = subprocess.Popen(
            ["/usr/bin/python3", str(p_scr), base_topic, test_topic],
            env=t_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        time.sleep(0.15)
        raw["proc_pre"] = read_proc_stats(tp.pid)
        time.sleep(0.45)
        raw["proc_peak"] = read_proc_stats(tp.pid)
        try:
            t_out, t_err = tp.communicate(timeout=5.8)
        except subprocess.TimeoutExpired:
            raw["target_timed_out"] = True
            kill_pgrp(tp)
            t_out, t_err = "", "target_timed_out"

        t_ready, t_sum = parse_target_output(t_out)
        base_rx = list(t_sum.get("base_rx") or [])
        raw["target_ready"] = t_ready
        raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
        raw["stimulus_applied"] = True
        raw["target_rc"] = tp.returncode
        raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
        raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
        raw["target_summary"] = t_sum
        raw["qos_observations"] = {
            "xml_submode": xml_submode,
            "inconsistent_qos_rejected_cleanly": bool(t_sum.get("inconsistent_qos_rejected_cleanly", False)),
            "declared_tl_depth": 12,
            "actual_tl_retained_count": int(t_sum.get("test_rx_count", 0)),
        }

    else:
        # Topic-specific XML profile merge + EXCLUSIVE OwnershipStrength multi-writer arbitration (or max_instances bound)
        is_excl = (xml_submode == "exclusive_ownership_strength_arbitration")
        fast_xml_path = "/tmp/s2_xml_excl.xml"
        Path(fast_xml_path).write_text(
            '<?xml version="1.0" encoding="UTF-8" ?>\n'
            '<dds xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">\n'
            '  <profiles>\n'
            '    <transport_descriptors>\n'
            '      <transport_descriptor><transport_id>udp_lo</transport_id><type>UDPv4</type>'
            '      <interfaceWhiteList><address>127.0.0.1</address></interfaceWhiteList></transport_descriptor>\n'
            '    </transport_descriptors>\n'
            '    <participant profile_name="p_def" is_default_profile="true">\n'
            '      <rtps><userTransports><transport_id>udp_lo</transport_id></userTransports>'
            '      <useBuiltinTransports>false</useBuiltinTransports></rtps>\n'
            '    </participant>\n'
            f'    <data_reader profile_name="{test_topic}">\n'
            + (
                '      <qos><ownership><kind>EXCLUSIVE</kind></ownership></qos>\n'
                if is_excl
                else '      <topic><resourceLimitsQos><max_samples>32</max_samples><max_instances>16</max_instances><max_samples_per_instance>2</max_samples_per_instance></resourceLimitsQos></topic>\n'
            )
            + '    </data_reader>\n'
            '  </profiles>\n'
            '</dds>\n',
            encoding="utf-8",
        )
        t_env = make_env(rmw, domain_id, custom_fast_xml=fast_xml_path, use_xml_qos=True)
        spdp_mc = 7400 + 250 * domain_id
        cap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        cap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            cap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
        cap.bind(("0.0.0.0", spdp_mc))
        cap.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("239.255.0.1"), socket.inet_aton("127.0.0.1")))
        cap.settimeout(0.15)

        t_arg = json.dumps({
            "base_topic": base_topic,
            "test_topic": test_topic,
            "out_topic": out_topic,
            "duration_sec": 2.45,
        })
        tp = subprocess.Popen(
            ["/usr/bin/python3", str(target_script_path), t_arg],
            env=t_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        spdp_tpl = None
        t_end = time.monotonic() + 1.5
        while time.monotonic() < t_end:
            try:
                pkt, addr = cap.recvfrom(65535)
                tpl = parse_rtps_builtin_packet(pkt, src_port=addr[1], dst_port=spdp_mc)
                if tpl and tpl.writer_entity_id == ENTITY_SPDP_WRITER:
                    spdp_tpl = tpl
                    break
            except socket.timeout:
                pass
        cap.close()
        raw["proc_pre"] = read_proc_stats(tp.pid)

        # Baseline peer (default UDP env so it matches base_topic!)
        base_env = make_env(rmw, domain_id)
        p_code = (
            "import rclpy, sys, time\n"
            "from std_msgs.msg import String\n"
            "bt = sys.argv[1]\n"
            "rclpy.init(); n = rclpy.create_node('s2_xml_bp')\n"
            "p = n.create_publisher(String, bt, 10)\n"
            "for i in range(3):\n"
            "    m = String(); m.data = f'SEED_{i}'; p.publish(m); rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.06)\n"
            "time.sleep(0.9)\n"
            "for i in range(4):\n"
            "    m = String(); m.data = f'HEALTH_{i}'; p.publish(m); rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.06)\n"
            "n.destroy_node(); rclpy.shutdown()\n"
        )
        bp = subprocess.Popen(["/usr/bin/python3", "-c", p_code, base_topic], env=base_env, start_new_session=True)

        if spdp_tpl is not None:
            raw["templates_captured"] = True
            meta_uc = extract_metatraffic_unicast_port(spdp_tpl.parameters, 7410 + 250 * domain_id)
            user_uc = 7411 + 250 * domain_id
            for pid_k, val in spdp_tpl.parameters:
                if pid_k == PID_DEFAULT_UNICAST_LOCATOR and len(val) >= 24:
                    lk, lp = struct.unpack("<iI", val[:8])
                    if lk == 1 and lp > 0:
                        user_uc = lp

            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sk.bind(("127.0.0.1", 0))
            sk.settimeout(0.08)
            p_sk = sk.getsockname()[1]
            fake_pref = b"\x66\x77\x88\x99\x11\x22\x33\x44\x55\x66\x44\x01"

            sp = [(k, v) for k, v in spdp_tpl.parameters if k not in (PID_PARTICIPANT_GUID, PID_METATRAFFIC_UNICAST_LOCATOR, PID_DEFAULT_UNICAST_LOCATOR, PID_UNICAST_LOCATOR, PID_MULTICAST_LOCATOR)]
            sp.insert(0, (PID_PARTICIPANT_GUID, fake_pref + ENTITY_PARTICIPANT))
            sp.append((PID_METATRAFFIC_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_sk, ipv4="127.0.0.1")))
            sp.append((PID_DEFAULT_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_sk, ipv4="127.0.0.1")))
            sk.sendto(build_rtps_builtin_data_packet(
                protocol_header_prefix=spdp_tpl.header,
                sender_guid_prefix=fake_pref,
                dest_guid_prefix=spdp_tpl.guid_prefix,
                reader_entity_id=ENTITY_SPDP_READER,
                writer_entity_id=ENTITY_SPDP_WRITER,
                seq_num=1,
                pl_body=encode_parameter_list(sp),
            ), ("127.0.0.1", meta_uc))

            # Capture target SEDP templates (both Reader EID and Publisher XTypes metadata!)
            reader_eids = {}
            extra_type_pids = []
            t_w = time.monotonic() + 0.45
            while time.monotonic() < t_w:
                try:
                    pkt, addr = sk.recvfrom(65535)
                    stpl = parse_rtps_builtin_packet(pkt, src_port=addr[1], dst_port=p_sk)
                    if stpl and stpl.writer_entity_id == ENTITY_SEDP_SUB_WRITER:
                        tn, reid = extract_sedp_topic_and_eid(stpl.parameters)
                        if tn:
                            reader_eids[tn] = reid
                    elif stpl and stpl.writer_entity_id == ENTITY_SEDP_PUB_WRITER and not extra_type_pids:
                        tn, _ = extract_sedp_topic_and_eid(stpl.parameters)
                        if tn == ("rt" + out_topic):
                            extra_type_pids = [(k, v) for k, v in stpl.parameters if k in (PID_TYPE_INFORMATION, PID_USER_DATA)]
                except socket.timeout:
                    pass

            t_reid = reader_eids.get("rt" + test_topic, b"\x00\x00\x00\x00")
            if is_excl:
                # Two EXCLUSIVE writers: LOW (strength=10) & HIGH (strength=50), then HIGH disposes
                for sn, weid, str_val in [(1, b"\x00\x00\x71\x03", 10), (2, b"\x00\x00\x72\x03", 50)]:
                    wp = [
                        (PID_ENDPOINT_GUID, fake_pref + weid),
                        (PID_PARTICIPANT_GUID, fake_pref + ENTITY_PARTICIPANT),
                        (PID_TOPIC_NAME, cdr_string_param(("rt" + test_topic).encode("utf-8"))),
                        (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                        (PID_RELIABILITY, struct.pack("<III", 2, 0, 0)),
                        (PID_DURABILITY, struct.pack("<I", 0)),
                        (PID_OWNERSHIP, encode_ownership_pid(1)),
                        (PID_OWNERSHIP_STRENGTH, encode_ownership_strength_pid(str_val)),
                        (PID_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_sk, ipv4="127.0.0.1")),
                    ] + extra_type_pids
                    sk.sendto(build_rtps_builtin_data_packet(
                        protocol_header_prefix=spdp_tpl.header,
                        sender_guid_prefix=fake_pref,
                        dest_guid_prefix=spdp_tpl.guid_prefix,
                        reader_entity_id=ENTITY_SEDP_PUB_READER,
                        writer_entity_id=ENTITY_SEDP_PUB_WRITER,
                        seq_num=sn,
                        pl_body=encode_parameter_list(wp),
                        append_heartbeat=True,
                        heartbeat_count=sn,
                    ), ("127.0.0.1", meta_uc))
                    raw["wire_packet_count"] += 1
                time.sleep(0.15)
                # Send HIGH_1 first so HIGH establishes ownership, then LOW_1 (must be suppressed!), then HIGH_2!
                sk.sendto(build_keyed_or_user_data_packet(protocol_header_prefix=spdp_tpl.header, sender_guid_prefix=fake_pref, dest_guid_prefix=spdp_tpl.guid_prefix, reader_entity_id=t_reid, writer_entity_id=b"\x00\x00\x72\x03", seq_num=1, text="OWN_HIGH_1"), ("127.0.0.1", user_uc))
                time.sleep(0.06)
                sk.sendto(build_keyed_or_user_data_packet(protocol_header_prefix=spdp_tpl.header, sender_guid_prefix=fake_pref, dest_guid_prefix=spdp_tpl.guid_prefix, reader_entity_id=t_reid, writer_entity_id=b"\x00\x00\x71\x03", seq_num=1, text="OWN_LOW_WHILE_HIGH_LIVE"), ("127.0.0.1", user_uc))
                time.sleep(0.06)
                sk.sendto(build_keyed_or_user_data_packet(protocol_header_prefix=spdp_tpl.header, sender_guid_prefix=fake_pref, dest_guid_prefix=spdp_tpl.guid_prefix, reader_entity_id=t_reid, writer_entity_id=b"\x00\x00\x72\x03", seq_num=2, text="OWN_HIGH_2"), ("127.0.0.1", user_uc))
                raw["wire_packet_count"] += 3
            else:
                # 512-instance PID_KEY_HASH flood against XML max_instances=16 topic profile
                wp = [
                    (PID_ENDPOINT_GUID, fake_pref + b"\x00\x00\x73\x03"),
                    (PID_PARTICIPANT_GUID, fake_pref + ENTITY_PARTICIPANT),
                    (PID_TOPIC_NAME, cdr_string_param(("rt" + test_topic).encode("utf-8"))),
                    (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                    (PID_RELIABILITY, struct.pack("<III", 2, 0, 0)),
                    (PID_DURABILITY, struct.pack("<I", 0)),
                    (PID_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_sk, ipv4="127.0.0.1")),
                ] + extra_type_pids
                sk.sendto(build_rtps_builtin_data_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=fake_pref,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=ENTITY_SEDP_PUB_READER,
                    writer_entity_id=ENTITY_SEDP_PUB_WRITER,
                    seq_num=1,
                    pl_body=encode_parameter_list(wp),
                    append_heartbeat=True,
                    heartbeat_count=1,
                ), ("127.0.0.1", meta_uc))
                time.sleep(0.15)
                for k in range(1, 513):
                    kh = struct.pack("<QQ", k, k ^ 0x9988776655443322)
                    sk.sendto(build_keyed_or_user_data_packet(
                        protocol_header_prefix=spdp_tpl.header,
                        sender_guid_prefix=fake_pref,
                        dest_guid_prefix=spdp_tpl.guid_prefix,
                        reader_entity_id=t_reid,
                        writer_entity_id=b"\x00\x00\x73\x03",
                        seq_num=k,
                        text=f"INST_{k}",
                        key_hash=kh,
                        append_heartbeat=(k % 64 == 0),
                    ), ("127.0.0.1", user_uc))
                raw["wire_packet_count"] += 513
            sk.close()

        raw["proc_peak"] = read_proc_stats(tp.pid)
        try:
            bp.communicate(timeout=3.5)
        except subprocess.TimeoutExpired:
            kill_pgrp(bp)
        try:
            t_out, t_err = tp.communicate(timeout=5.8)
        except subprocess.TimeoutExpired:
            raw["target_timed_out"] = True
            kill_pgrp(tp)
            t_out, t_err = "", "target_timed_out"

        t_ready, t_sum = parse_target_output(t_out)
        base_rx = list(t_sum.get("base_rx") or [])
        raw["target_ready"] = t_ready
        raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
        raw["stimulus_applied"] = raw["wire_packet_count"] > 0
        raw["target_rc"] = tp.returncode
        raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
        raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
        raw["target_summary"] = t_sum
        raw["qos_observations"] = {
            "xml_submode": xml_submode,
            "xml_exclusive_active_on_rmw": (rmw == "rmw_fastrtps_cpp" and is_excl),
            "low_strength_delivered_while_high_live": ("OWN_LOW_WHILE_HIGH_LIVE" in (t_sum.get("test_rx") or [])),
            "high_strength_delivered": any(str(x).startswith("OWN_HIGH_") for x in (t_sum.get("test_rx") or [])),
        }

# ============================================================================
# MODE D: standard_sedp_rxo_and_key_flood (External SEDP RxO & 2,048 key flood)
# ============================================================================
else:
    t_env = make_env(rmw, domain_id)
    spdp_mc = 7400 + 250 * domain_id
    cap = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    cap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        cap.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    except OSError:
        pass
    cap.bind(("0.0.0.0", spdp_mc))
    cap.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("4s4s", socket.inet_aton("239.255.0.1"), socket.inet_aton("127.0.0.1")))
    cap.settimeout(0.15)

    t_arg = json.dumps({
        "base_topic": base_topic,
        "test_topic": test_topic,
        "out_topic": out_topic,
        "duration_sec": target_dur,
        "sub_best_effort": bool(target_overrides.get("sub_best_effort", False)),
        "sub_transient_local": bool(target_overrides.get("sub_transient_local", False)),
        "sub_depth": int(target_overrides.get("sub_depth", 20)),
        "sub_lifespan_ms": target_overrides.get("sub_lifespan_ms"),
    })
    tp = subprocess.Popen(
        ["/usr/bin/python3", str(target_script_path), t_arg],
        env=t_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    spdp_tpl = None
    t_end = time.monotonic() + 1.5
    while time.monotonic() < t_end:
        try:
            pkt, addr = cap.recvfrom(65535)
            tpl = parse_rtps_builtin_packet(pkt, src_port=addr[1], dst_port=spdp_mc)
            if tpl and tpl.writer_entity_id == ENTITY_SPDP_WRITER:
                spdp_tpl = tpl
                break
        except socket.timeout:
            pass
    cap.close()
    raw["proc_pre"] = read_proc_stats(tp.pid)

    p_code = (
        "import rclpy, sys, time\n"
        "from std_msgs.msg import String\n"
        "bt, dur = sys.argv[1], float(sys.argv[2])\n"
        "rclpy.init(); n = rclpy.create_node('s2_base_p')\n"
        "p = n.create_publisher(String, bt, 10)\n"
        "for i in range(3):\n"
        "    m = String(); m.data = f'SEED_{i}'; p.publish(m); rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.05)\n"
        "t_m = time.monotonic()\n"
        "while time.monotonic() - t_m < max(0.35, dur - 1.1):\n"
        "    rclpy.spin_once(n, timeout_sec=0.05)\n"
        "for i in range(4):\n"
        "    m = String(); m.data = f'HEALTH_{i}'; p.publish(m); rclpy.spin_once(n, timeout_sec=0.02); time.sleep(0.05)\n"
        "n.destroy_node(); rclpy.shutdown()\n"
    )
    bp = subprocess.Popen(["/usr/bin/python3", "-c", p_code, base_topic, str(target_dur)], env=t_env, start_new_session=True)

    obs = {"rxo_reader_out_samples": 0}
    if spdp_tpl is not None:
        raw["templates_captured"] = True
        meta_uc = extract_metatraffic_unicast_port(spdp_tpl.parameters, 7410 + 250 * domain_id)
        user_uc = 7411 + 250 * domain_id
        for pid_k, val in spdp_tpl.parameters:
            if pid_k == PID_DEFAULT_UNICAST_LOCATOR and len(val) >= 24:
                lk, lp = struct.unpack("<iI", val[:8])
                if lk == 1 and lp > 0:
                    user_uc = lp

        sk_meta = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk_meta.bind(("127.0.0.1", 0))
        sk_meta.settimeout(0.07)
        p_meta = sk_meta.getsockname()[1]

        sk_rxo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sk_rxo.bind(("127.0.0.1", 0))
        sk_rxo.setblocking(False)
        p_rxo = sk_rxo.getsockname()[1]

        base_spdp_clean = [
            (k, v) for k, v in spdp_tpl.parameters
            if k not in (PID_PARTICIPANT_GUID, PID_METATRAFFIC_UNICAST_LOCATOR, PID_DEFAULT_UNICAST_LOCATOR, PID_UNICAST_LOCATOR, PID_MULTICAST_LOCATOR)
        ]

        # Announce synthetic participant #1 first so target pushes its SEDP endpoints (giving us exact reader_eid & XTypes PIDs!)
        pref0 = b"\x66\x55\x44\x33\x22\x11\x00\x99\x88\x77\x55\x01"
        sp0 = list(base_spdp_clean)
        sp0.insert(0, (PID_PARTICIPANT_GUID, pref0 + ENTITY_PARTICIPANT))
        sp0.append((PID_METATRAFFIC_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_meta, ipv4="127.0.0.1")))
        sp0.append((PID_DEFAULT_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_rxo, ipv4="127.0.0.1")))
        sp0_pkt = build_rtps_builtin_data_packet(
            protocol_header_prefix=spdp_tpl.header,
            sender_guid_prefix=pref0,
            dest_guid_prefix=spdp_tpl.guid_prefix,
            reader_entity_id=ENTITY_SPDP_READER,
            writer_entity_id=ENTITY_SPDP_WRITER,
            seq_num=1,
            pl_body=encode_parameter_list(sp0),
        )
        sk_meta.sendto(sp0_pkt, ("127.0.0.1", meta_uc))
        raw["wire_packet_count"] += 1
        raw["wire_receipts"].append({"kind": "SPDP_S2_INIT", "dst_port": meta_uc, "len": len(sp0_pkt), "sha256": hashlib.sha256(sp0_pkt).hexdigest()})

        reader_eids = {}
        extra_type_pids = []
        t_harv = time.monotonic() + 0.42
        while time.monotonic() < t_harv:
            try:
                pkt, addr = sk_meta.recvfrom(65535)
                stpl = parse_rtps_builtin_packet(pkt, src_port=addr[1], dst_port=p_meta)
                if stpl and stpl.writer_entity_id == ENTITY_SEDP_SUB_WRITER:
                    tn, reid = extract_sedp_topic_and_eid(stpl.parameters)
                    if tn:
                        reader_eids[tn] = reid
                elif stpl and stpl.writer_entity_id == ENTITY_SEDP_PUB_WRITER and not extra_type_pids:
                    tn, _ = extract_sedp_topic_and_eid(stpl.parameters)
                    if tn == ("rt" + out_topic):
                        extra_type_pids = [(k, v) for k, v in stpl.parameters if k in (PID_TYPE_INFORMATION, PID_USER_DATA)]
            except socket.timeout:
                pass

        t_reid = reader_eids.get("rt" + test_topic, b"\x00\x00\x00\x00")
        w_sn = 0
        r_sn = 0

        def send_rec(pkt_b: bytes, prt: int, kind_lbl: str):
            try:
                sk_meta.sendto(pkt_b, ("127.0.0.1", prt))
                raw["wire_packet_count"] += 1
                if len(raw["wire_receipts"]) < 24:
                    raw["wire_receipts"].append({
                        "kind": kind_lbl,
                        "dst_port": prt,
                        "len": len(pkt_b),
                        "sha256": hashlib.sha256(pkt_b).hexdigest(),
                    })
            except OSError as exc:
                raw["peer_errors"].append(f"{kind_lbl}:{exc}")

        for st_idx, step in enumerate(wire_steps):
            skind = str(step.get("kind") or "")
            if skind == "sedp_rxo_writer":
                w_sn += 1
                ent_kind = int(step.get("writer_entity_kind", 0x03)) & 0xFF
                weid = struct.pack(">I", (0x00004000 | ((w_sn & 0xFF) << 8) | ent_kind))
                rel_kind = int(step.get("reliability_kind", 2))
                dur_kind = int(step.get("durability_kind", 0))
                wp = [
                    (PID_ENDPOINT_GUID, pref0 + weid),
                    (PID_PARTICIPANT_GUID, pref0 + ENTITY_PARTICIPANT),
                    (PID_TOPIC_NAME, cdr_string_param(("rt" + test_topic).encode("utf-8"))),
                    (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                    (PID_RELIABILITY, struct.pack("<III", rel_kind, 0, 0)),
                    (PID_DURABILITY, struct.pack("<I", dur_kind)),
                    (PID_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_meta, ipv4="127.0.0.1")),
                ] + list(extra_type_pids)
                if "ownership_kind" in step:
                    wp.append((PID_OWNERSHIP, encode_ownership_pid(int(step["ownership_kind"]))))
                if "ownership_strength" in step:
                    wp.append((PID_OWNERSHIP_STRENGTH, encode_ownership_strength_pid(int(step["ownership_strength"]))))
                if "partitions" in step:
                    wp.append((PID_PARTITION, encode_partition_pid(
                        list(step["partitions"]),
                        declared_count_override=step.get("partition_count_override"),
                    )))
                if "destination_order_kind" in step:
                    wp.append((PID_DESTINATION_ORDER, encode_destination_order_pid(int(step["destination_order_kind"]))))
                if "presentation" in step:
                    pr = dict(step["presentation"])
                    wp.append((PID_PRESENTATION, encode_presentation_pid(
                        int(pr.get("scope", 0)),
                        coherent_access=bool(pr.get("coherent", False)),
                        ordered_access=bool(pr.get("ordered", False)),
                    )))
                if "latency_budget_sec" in step:
                    wp.append((PID_LATENCY_BUDGET, encode_duration_pid(int(step["latency_budget_sec"]), int(step.get("latency_budget_frac", 0)))))
                if "lifespan_sec" in step:
                    wp.append((PID_LIFESPAN, encode_duration_pid(int(step["lifespan_sec"]), int(step.get("lifespan_frac", 0)))))
                if "deadline_sec" in step:
                    wp.append((PID_DEADLINE, encode_duration_pid(int(step["deadline_sec"]), 0)))
                if "history" in step:
                    hs = dict(step["history"])
                    wp.append((PID_HISTORY, encode_history_pid(int(hs.get("kind", 0)), int(hs.get("depth", 10)), truncate_to=hs.get("truncate_to"))))
                if "resource_limits" in step:
                    rl = dict(step["resource_limits"])
                    wp.append((PID_RESOURCE_LIMITS, encode_resource_limits_pid(
                        int(rl.get("max_samples", 10)),
                        int(rl.get("max_instances", 1)),
                        int(rl.get("max_samples_per_instance", 10)),
                        truncate_to=rl.get("truncate_to"),
                    )))
                if step.get("include_durability_service"):
                    ds = dict(step["include_durability_service"])
                    wp.append((PID_DURABILITY_SERVICE, encode_durability_service_pid(
                        history_kind=int(ds.get("history_kind", 0)),
                        history_depth=int(ds.get("history_depth", 5)),
                        max_samples=int(ds.get("max_samples", 4)),
                        max_instances=int(ds.get("max_instances", 1)),
                        max_samples_per_instance=int(ds.get("max_samples_per_instance", 3)),
                    )))

                sedp_w = build_rtps_builtin_data_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=pref0,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=ENTITY_SEDP_PUB_READER,
                    writer_entity_id=ENTITY_SEDP_PUB_WRITER,
                    seq_num=w_sn,
                    pl_body=encode_parameter_list(wp),
                    append_heartbeat=True,
                    heartbeat_count=w_sn,
                )
                send_rec(sedp_w, meta_uc, "SEDP_RXO_WRITER")
                time.sleep(0.14)

                flood_cnt = int(step.get("key_flood_count", 0))
                if flood_cnt > 0:
                    disp_every = int(step.get("dispose_every", 0))
                    key_only = bool(step.get("key_only_flag", False))
                    for k in range(1, flood_cnt + 1):
                        kh = struct.pack("<QQ", k, k ^ 0xA55AA55AA55AA55A)
                        st_fl = 3 if (disp_every > 0 and (k % disp_every == 0)) else None
                        upkt = build_keyed_or_user_data_packet(
                            protocol_header_prefix=spdp_tpl.header,
                            sender_guid_prefix=pref0,
                            dest_guid_prefix=spdp_tpl.guid_prefix,
                            reader_entity_id=t_reid,
                            writer_entity_id=weid,
                            seq_num=k,
                            text=f"KFLOOD_{k}",
                            key_hash=kh,
                            status_info_flags=st_fl,
                            key_only_flag=key_only,
                            append_heartbeat=(k % 128 == 0 or k == flood_cnt),
                        )
                        try:
                            sk_meta.sendto(upkt, ("127.0.0.1", user_uc))
                            raw["wire_packet_count"] += 1
                        except OSError:
                            break
                    obs["key_flood_sent"] = flood_cnt
                elif step.get("send_sample", True):
                    stxt = str(step.get("sample_text", f"RXO_W_{w_sn}"))
                    kh_b = (b"\x33" * 16) if ent_kind == 0x02 else None
                    upkt = build_keyed_or_user_data_packet(
                        protocol_header_prefix=spdp_tpl.header,
                        sender_guid_prefix=pref0,
                        dest_guid_prefix=spdp_tpl.guid_prefix,
                        reader_entity_id=t_reid,
                        writer_entity_id=weid,
                        seq_num=1,
                        text=stxt,
                        key_hash=kh_b,
                        key_only_flag=bool(step.get("key_only_flag", False)),
                    )
                    send_rec(upkt, user_uc, "RXO_USER_DATA")
                time.sleep(float(step.get("sleep_after", 0.1)))

            elif skind == "sedp_rxo_reader":
                r_sn += 1
                ent_kind = int(step.get("reader_entity_kind", 0x04)) & 0xFF
                reid = struct.pack(">I", (0x00005000 | ((r_sn & 0xFF) << 8) | ent_kind))
                rel_kind = int(step.get("reliability_kind", 2))
                dur_kind = int(step.get("durability_kind", 0))
                rp = [
                    (PID_ENDPOINT_GUID, pref0 + reid),
                    (PID_PARTICIPANT_GUID, pref0 + ENTITY_PARTICIPANT),
                    (PID_TOPIC_NAME, cdr_string_param(("rt" + out_topic).encode("utf-8"))),
                    (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
                    (PID_RELIABILITY, struct.pack("<III", rel_kind, 0, 0)),
                    (PID_DURABILITY, struct.pack("<I", dur_kind)),
                    (PID_UNICAST_LOCATOR, encode_rtps_locator(LOCATOR_KIND_UDPV4, p_rxo, ipv4="127.0.0.1")),
                ] + list(extra_type_pids)
                if "destination_order_kind" in step:
                    rp.append((PID_DESTINATION_ORDER, encode_destination_order_pid(int(step["destination_order_kind"]))))
                if "presentation" in step:
                    pr = dict(step["presentation"])
                    rp.append((PID_PRESENTATION, encode_presentation_pid(
                        int(pr.get("scope", 0)),
                        coherent_access=bool(pr.get("coherent", False)),
                        ordered_access=bool(pr.get("ordered", False)),
                    )))
                if "ownership_kind" in step:
                    rp.append((PID_OWNERSHIP, encode_ownership_pid(int(step["ownership_kind"]))))
                if "partitions" in step:
                    rp.append((PID_PARTITION, encode_partition_pid(list(step["partitions"]))))
                if "latency_budget_sec" in step:
                    rp.append((PID_LATENCY_BUDGET, encode_duration_pid(int(step["latency_budget_sec"]), 0)))
                if "time_based_filter_sec" in step:
                    rp.append((PID_TIME_BASED_FILTER, encode_duration_pid(int(step["time_based_filter_sec"]), int(step.get("time_based_filter_frac", 0)))))
                if "cft_param_count" in step:
                    pcnt = int(step["cft_param_count"])
                    plist = [f"'NONE_{k}'" for k in range(pcnt)]
                    expr_s = str(step.get("cft_expr") or ("data = %0 OR data = %104" if pcnt > 104 else "data = %0"))
                    rp.append((PID_CONTENT_FILTER_PROPERTY, encode_cft_property_pid(
                        f"cft_{r_sn}",
                        "rt" + out_topic,
                        "DDSSQL",
                        expr_s,
                        plist,
                        declared_param_count_override=step.get("cft_declared_count_override"),
                    )))

                sedp_r = build_rtps_builtin_data_packet(
                    protocol_header_prefix=spdp_tpl.header,
                    sender_guid_prefix=pref0,
                    dest_guid_prefix=spdp_tpl.guid_prefix,
                    reader_entity_id=ENTITY_SEDP_SUB_READER,
                    writer_entity_id=ENTITY_SEDP_SUB_WRITER,
                    seq_num=r_sn,
                    pl_body=encode_parameter_list(rp),
                    append_heartbeat=True,
                    heartbeat_count=r_sn,
                )
                send_rec(sedp_r, meta_uc, "SEDP_RXO_READER")
                wait_r = float(step.get("measure_out_sec", 0.52))
                time.sleep(wait_r)
                leaked_out = 0
                while True:
                    try:
                        d, _ = sk_rxo.recvfrom(65535)
                        if d.startswith(RTPS_MAGIC) and b"OUT_" in d:
                            leaked_out += 1
                    except BlockingIOError:
                        break
                obs["rxo_reader_out_samples"] = obs.get("rxo_reader_out_samples", 0) + leaked_out

        sk_meta.close()
        sk_rxo.close()

    raw["proc_peak"] = read_proc_stats(tp.pid)
    try:
        bp.communicate(timeout=4.0)
    except subprocess.TimeoutExpired:
        kill_pgrp(bp)
    try:
        t_out, t_err = tp.communicate(timeout=4.8)
    except subprocess.TimeoutExpired:
        raw["target_timed_out"] = True
        kill_pgrp(tp)
        t_out, t_err = "", "target_timed_out"

    t_ready, t_sum = parse_target_output(t_out)
    base_rx = list(t_sum.get("base_rx") or [])
    raw["target_ready"] = t_ready
    raw["seed_ready"] = any(str(x).startswith("SEED_") for x in base_rx)
    raw["stimulus_applied"] = bool(raw["templates_captured"] and raw["wire_packet_count"] > 0 and not raw["peer_errors"])
    raw["target_rc"] = tp.returncode
    raw["target_signal"] = _signal_name(-tp.returncode) if (isinstance(tp.returncode, int) and tp.returncode < 0) else None
    raw["target_stderr"] = (t_err[:1200] + "\n...\n" + t_err[-1200:]) if len(t_err) > 2500 else t_err
    raw["target_summary"] = t_sum
    raw["qos_observations"] = obs

Path(out_raw_path).write_text(json.dumps(raw, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
"""


class QoSResourceCarrier:
    """Isolated external/public blackbox QoS, History, ResourceLimits & Keyed-Instance runtime carrier for S2."""

    carrier_id = "qos_resource_loopback"

    def accepts(self, scenario) -> bool:
        return getattr(scenario, "carrier", None) == self.carrier_id

    def apply(self, scenario, prepared: Mapping[str, Any], *, execution: Mapping[str, Any]) -> dict[str, Any]:
        out_dir = Path(execution["output_dir"]).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        raw_path = out_dir / "s2_qos_raw.json"

        rmw = str(execution["rmw"])
        peer_rmw = str(execution.get("peer_rmw") or rmw)
        domain_id = int(execution.get("domain_id", 125))
        ros_setup = str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash"))
        target_dur = float(execution.get("target_duration_sec", 2.45))
        malloc_perturb = int(execution.get("malloc_perturb", 42))
        src_root = str(Path(__file__).resolve().parents[2])

        driver_cfg = {
            "rmw": rmw,
            "peer_rmw": peer_rmw,
            "domain_id": domain_id,
            "operator_id": prepared.get("operator_id", ""),
            "operator_chain": prepared.get("operator_chain", ""),
            "family": prepared.get("family", ""),
            "base_topic": prepared["base_topic"],
            "test_topic": prepared["test_topic"],
            "out_topic": prepared["out_topic"],
            "mutation_spec": dict(prepared.get("mutation_spec") or {}),
            "oracle_expectations": dict(prepared.get("oracle_expectations") or {}),
            "target_duration_sec": target_dur,
            "malloc_perturb": malloc_perturb,
            "target_script_source": _S2_TARGET_NODE_SCRIPT,
        }

        with tempfile.TemporaryDirectory(prefix="r2f_s2_sbx_") as tdir:
            tpath = Path(tdir)
            cfg_file = tpath / "driver_cfg.json"
            drv_file = tpath / "sandbox_driver.py"
            cfg_file.write_text(json.dumps(driver_cfg, ensure_ascii=False), encoding="utf-8")
            drv_file.write_text(_S2_SANDBOX_DRIVER, encoding="utf-8")

            shell_cmd = (
                "set -e\n"
                "mount -t tmpfs -o size=128M tmpfs /dev/shm\n"
                "ip link set lo up\n"
                "ip link set lo multicast on\n"
                f"source '{ros_setup}'\n"
                f"/usr/bin/python3 '{drv_file}' '{src_root}' '{cfg_file}' '{raw_path}' || true\n"
            )

            outer_to = False
            try:
                subprocess.run(
                    ["unshare", "-Urnm", "bash", "-c", shell_cmd],
                    capture_output=True,
                    text=True,
                    timeout=max(16.0, target_dur + 11.0),
                )
            except subprocess.TimeoutExpired:
                outer_to = True

        if raw_path.is_file():
            raw_data = json.loads(raw_path.read_text(encoding="utf-8"))
        else:
            raw_data = {
                "rmw": rmw,
                "peer_rmw": peer_rmw,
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
