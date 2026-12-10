"""Pure external blackbox OMG DDS-XTypes v1.3, RIHS01 TypeHash, TypeLookup & Jazzy GetTypeDescription carrier for S4.

Strictly scoped to local sandboxed QA inside ``unshare -Urn`` loopback (with
``ip link set lo multicast on``):
- Spawns a standard ROS 2 ``target_node`` (with Jazzy's default public
  ``/<node>/get_type_description`` service enabled, plus ``String``,
  ``ParameterValue``, and ``TypeDescription`` endpoints and ``EventCallbacks``).
- Spawns an external ``stimulus_peer`` (configurable same-RMW or cross-RMW)
  that verifies baseline seed connectivity, exercises complex/nested schema
  interoperability and ``GetTypeDescription`` service requests, and runs
  post-stimulus health checks.
- Captures authentic SPDP/SEDP templates over ``lo`` and dispatches structured
  external XTypes discovery/RPC packets (SEDP ``PID_TYPE_INFORMATION 0x0075``,
  ``PID_TYPE_OBJECT 0x0072``, ``PID_DATA_REPRESENTATION 0x0073``,
  ``PID_TYPE_CONSISTENCY_ENFORCEMENT 0x0074``, ``PID_USER_DATA`` ``RIHS01_``
  type hashes, and builtin ``TypeLookup`` ``0x000300c3..0x000301c4`` packets),
  recording ``/proc/<pid>`` resource metrics and ROS 2 graph ``topic_type_hash``
  projections.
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
from pathlib import Path
from typing import Any, Mapping

from .rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_READER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_BUILTIN_ENDPOINT_SET,
    PID_DEFAULT_UNICAST_LOCATOR,
    PID_ENDPOINT_GUID,
    PID_KEY_HASH,
    PID_METATRAFFIC_UNICAST_LOCATOR,
    PID_PARTICIPANT_GUID,
    PID_PARTICIPANT_LEASE_DURATION,
    PID_STATUS_INFO,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    PID_USER_DATA,
    RtpsBuiltinDataTemplate,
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
    SUBMSG_DATA,
    SUBMSG_HEARTBEAT,
    SUBMSG_INFO_DST,
    _FASTDDS_UDPV4_XML,
    _pack_seq_num,
    _signal_name,
    build_inline_qos,
)

# Standard OMG DDS-XTypes v1.3 RTPS Parameter IDs & Builtin Entity IDs
PID_UNICAST_LOCATOR = 0x002F
PID_TYPE_OBJECT = 0x0072
PID_DATA_REPRESENTATION = 0x0073
PID_TYPE_CONSISTENCY_ENFORCEMENT = 0x0074
PID_TYPE_INFORMATION = 0x0075

ENTITY_TYPELOOKUP_REQ_WRITER = b"\x00\x03\x00\xc3"
ENTITY_TYPELOOKUP_REQ_READER = b"\x00\x03\x00\xc4"
ENTITY_TYPELOOKUP_REP_WRITER = b"\x00\x03\x01\xc3"
ENTITY_TYPELOOKUP_REP_READER = b"\x00\x03\x01\xc4"

ENCAP_XCDR2_LE = b"\x00\x08"
ENCAP_D_CDR2_LE = b"\x00\x09"
ENCAP_PL_CDR2_LE = b"\x00\x0a"

# Authentic OMG DDS-XTypes v1.3 Minimal & Complete TypeObject templates for @mutable struct m::Msg
AUTHENTIC_MINIMAL_HASH = bytes.fromhex("c98db93ad493dfb024310537ed8d")
AUTHENTIC_COMPLETE_HASH = bytes.fromhex("56e02920dc2f4318e8cf03cdf719")

AUTHENTIC_MINIMAL_TYPE_OBJECT = bytes.fromhex(
    "34000000f1510400010000000000000024000000020000000b00000000000000"
    "31000430f69126000c0000000100000009007000d304ba20"
)
AUTHENTIC_COMPLETE_TYPE_OBJECT = bytes.fromhex(
    "54000000f25104000f00000000000000070000006d3a3a4d7367000038000000"
    "02000000150000000000000031000400070000006b65795f6964000000000000"
    "140000000100000009007000060000006c6162656c000000"
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else (data + (b"\x00" * (4 - rem)))


def encode_pl_cdr2_member(
    member_id: int,
    body: bytes,
    *,
    must_understand: bool = False,
    lc: int = 4,
    nextint_override: int | None = None,
) -> bytes:
    """Encode a single XCDR2 PL_CDR2 EMHEADER1 member."""
    m_bit = 0x80000000 if must_understand else 0
    emheader = m_bit | ((lc & 0x7) << 28) | (member_id & 0x0FFFFFFF)
    if lc >= 4 or nextint_override is not None:
        decl_len = int(len(body) if nextint_override is None else nextint_override) & 0xFFFFFFFF
        return struct.pack("<II", emheader, decl_len) + pad4(body)
    return struct.pack("<I", emheader) + pad4(body)


def encode_type_identifier_with_size(
    ek: int = 0xF1,
    type_hash14: bytes = AUTHENTIC_MINIMAL_HASH,
    serialized_size: int = 56,
    *,
    dheader_override: int | None = None,
) -> bytes:
    """Encode OMG XTypes @appendable TypeIdentifierWithSize (4B DHEADER + 20B body)."""
    h14 = (type_hash14[:14]).ljust(14, b"\x00")
    inner = bytes([ek & 0xFF]) + h14 + b"\x00" + struct.pack("<I", serialized_size & 0xFFFFFFFF)
    dh = len(inner) if dheader_override is None else (dheader_override & 0xFFFFFFFF)
    return struct.pack("<I", dh) + inner


def encode_type_identifier_with_deps(
    ek: int = 0xF1,
    type_hash14: bytes = AUTHENTIC_MINIMAL_HASH,
    serialized_size: int = 56,
    dependent_count: int = 0,
    dependents: list[bytes] | None = None,
    *,
    dheader_override: int | None = None,
) -> bytes:
    """Encode OMG XTypes @appendable TypeIdentifierWithDependencies in XCDR2."""
    deps = list(dependents or [])
    tid_sz = encode_type_identifier_with_size(ek, type_hash14, serialized_size)
    seq_body = struct.pack("<I", len(deps)) + b"".join(deps)
    seq_xcdr2 = struct.pack("<I", len(seq_body)) + seq_body
    inner = tid_sz + struct.pack("<i", int(dependent_count)) + seq_xcdr2
    dh = len(inner) if dheader_override is None else (dheader_override & 0xFFFFFFFF)
    return struct.pack("<I", dh) + inner


def build_xtypes_type_information(
    *,
    min_ek: int = 0xF1,
    comp_ek: int = 0xF2,
    min_hash: bytes = AUTHENTIC_MINIMAL_HASH,
    comp_hash: bytes = AUTHENTIC_COMPLETE_HASH,
    min_dep_count: int = 0,
    min_deps: list[bytes] | None = None,
    comp_dep_count: int = 0,
    comp_deps: list[bytes] | None = None,
    include_minimal: bool = True,
    include_complete: bool = True,
    duplicate_minimal: bool = False,
    reorder_complete_first: bool = False,
    prepend_members: list[bytes] | None = None,
    append_members: list[bytes] | None = None,
    outer_dheader_override: int | None = None,
    truncate_to: int | None = None,
) -> bytes:
    """Build OMG DDS-XTypes v1.3 TypeInformation XCDR2 payload for PID_TYPE_INFORMATION (0x0075)."""
    members: list[bytes] = list(prepend_members or [])
    m_min = encode_pl_cdr2_member(
        0x1001,
        encode_type_identifier_with_deps(min_ek, min_hash, 56, min_dep_count, min_deps),
        must_understand=False,
        lc=4,
    )
    m_comp = encode_pl_cdr2_member(
        0x1002,
        encode_type_identifier_with_deps(comp_ek, comp_hash, 88, comp_dep_count, comp_deps),
        must_understand=False,
        lc=4,
    )
    if reorder_complete_first:
        if include_complete:
            members.append(m_comp)
        if include_minimal:
            members.append(m_min)
    else:
        if include_minimal:
            members.append(m_min)
        if duplicate_minimal:
            members.append(m_min)
        if include_complete:
            members.append(m_comp)
    if append_members:
        members.extend(append_members)
    inner = b"".join(members)
    dh = len(inner) if outer_dheader_override is None else (outer_dheader_override & 0xFFFFFFFF)
    out = struct.pack("<I", dh) + inner
    if truncate_to is not None and truncate_to >= 0:
        out = out[:truncate_to]
    return pad4(out)


def build_xtypes_type_object_pid(mode: str = "authentic_complete") -> bytes:
    """Build PID_TYPE_OBJECT (0x0072) payload variants for schema & discriminator testing."""
    if mode == "authentic_minimal":
        return pad4(AUTHENTIC_MINIMAL_TYPE_OBJECT)
    if mode == "authentic_complete":
        return pad4(AUTHENTIC_COMPLETE_TYPE_OBJECT)
    if mode == "invalid_type_kind_disc":
        # Flip TypeObject union discriminator from EK_COMPLETE (0xF2) / TK_STRUCTURE (0x51) to invalid 0xFE / 0x7F
        mut = bytearray(AUTHENTIC_COMPLETE_TYPE_OBJECT)
        mut[4] = 0xFE
        mut[5] = 0x7F
        return pad4(bytes(mut))
    if mode == "invalid_type_flags":
        # Set conflicting IS_FINAL | IS_APPENDABLE | IS_MUTABLE (0x07) + reserved flag bits (0xFFF8)
        mut = bytearray(AUTHENTIC_COMPLETE_TYPE_OBJECT)
        mut[6] = 0xFF
        mut[7] = 0xFF
        return pad4(bytes(mut))
    if mode == "zlib_corrupt_header":
        # Compressed TypeObject header claim with invalid deflate stream / truncated length
        return pad4(struct.pack("<I", 0x00004000) + b"\x78\x9c\xff\x00\x00\xff\xff\x03\x00")
    if mode == "deep_scope_typedef_bounds":
        # Runtime TypeObject with oversized scoped module identifier & claimed member count mismatch
        long_name = b"m::" * 96 + b"DeepScopedTypedefStruct\x00"
        name_cdr = struct.pack("<I", len(long_name)) + pad4(long_name)
        body = (
            b"\xf2\x51\x04\x00"
            + struct.pack("<II", 0x0F, 0)
            + name_cdr
            + struct.pack("<II", 0x00001000, 255)  # DHEADER + 255 claimed members with truncated body
        )
        return pad4(struct.pack("<I", len(body)) + body)
    return pad4(AUTHENTIC_COMPLETE_TYPE_OBJECT)


def encode_data_representation_pid(rep_ids: list[int]) -> bytes:
    """Encode PID_DATA_REPRESENTATION (0x0073): DataRepresentationIdSeq (int16 sequence)."""
    raw = struct.pack("<I", len(rep_ids)) + b"".join(struct.pack("<h", int(x)) for x in rep_ids)
    return pad4(raw)


def encode_type_consistency_pid(
    kind: int = 0,
    *,
    ignore_sequence_bounds: bool = False,
    ignore_string_bounds: bool = False,
    ignore_member_names: bool = False,
    prevent_type_widening: bool = True,
    force_type_validation: bool = True,
) -> bytes:
    """Encode PID_TYPE_CONSISTENCY_ENFORCEMENT (0x0074)."""
    return struct.pack(
        "<HBBBBBB",
        int(kind) & 0xFFFF,
        1 if ignore_sequence_bounds else 0,
        1 if ignore_string_bounds else 0,
        1 if ignore_member_names else 0,
        1 if prevent_type_widening else 0,
        1 if force_type_validation else 0,
        0,
    )


def encode_ros2_user_data_typehash(type_hash_token: bytes, *, enclave: bytes = b"/") -> bytes:
    """Encode ROS 2 Jazzy SEDP PID_USER_DATA (0x002C) byte sequence containing enclave & typehash."""
    raw = b"enclave=" + enclave + b";typehash=" + type_hash_token
    return pad4(struct.pack("<I", len(raw)) + raw)


def build_typelookup_packet(
    *,
    protocol_header_prefix: bytes,
    sender_guid_prefix: bytes,
    dest_guid_prefix: bytes,
    is_reply: bool = False,
    mode: str = "get_types_valid",
    seq_num: int = 1,
    encap: bytes = ENCAP_CDR_LE,
) -> bytes:
    """Build an RTPS packet targeting builtin TypeLookup Request (0x300c4) or Reply (0x301c4) reader."""
    writer_eid = ENTITY_TYPELOOKUP_REP_WRITER if is_reply else ENTITY_TYPELOOKUP_REQ_WRITER
    reader_eid = ENTITY_TYPELOOKUP_REP_READER if is_reply else ENTITY_TYPELOOKUP_REQ_READER

    req_writer_guid = sender_guid_prefix[:12] + ENTITY_TYPELOOKUP_REQ_WRITER
    sample_id = req_writer_guid + _pack_seq_num(seq_num, "<")
    inst_name = cdr_string_param(b"dds.builtin.TOS." + sender_guid_prefix[:8].hex().encode("ascii"))

    if not is_reply:
        rpc_hdr = sample_id + inst_name
        if mode == "get_types_valid":
            # Union TypeLookup_Call _d = 1 (TypeLookup_getTypes_HashId = 0x018252d3 in XTypes DDS-RPC)
            tids = struct.pack("<I", 1) + bytes([0xF2]) + AUTHENTIC_COMPLETE_HASH + b"\x00"
            call_body = struct.pack("<iI", 0x018252D3, 20) + tids
        elif mode == "get_deps_self_cycle":
            # TypeLookup_getTypeDependencies_HashId = 0x05aafb31 with self-referential cyclic hash pair & continuation point
            t1 = bytes([0xF1]) + AUTHENTIC_MINIMAL_HASH + b"\x00"
            t2 = bytes([0xF2]) + AUTHENTIC_MINIMAL_HASH + b"\x00"
            cont = struct.pack("<I", 32) + (b"\xff" * 32)
            inner = struct.pack("<I", 2) + t1 + t2 + cont
            call_body = struct.pack("<iI", 0x05AAFB31, len(inner)) + inner
        elif mode == "must_understand_unknown_op":
            # XCDR2 PL_CDR2 unknown must_understand member (M=1) inside TypeLookup_Request
            m_unk = encode_pl_cdr2_member(0x0777, b"\xde\xad\xbe\xef", must_understand=True, lc=4)
            call_body = struct.pack("<I", len(m_unk)) + m_unk
        elif mode == "oversized_tid_seq":
            # Claim huge TypeIdentifier sequence count with truncated wire body
            call_body = struct.pack("<iII", 0x018252D3, 16, 0x00100000) + bytes([0xF2]) + AUTHENTIC_COMPLETE_HASH + b"\x00"
        else:
            # Out-of-domain union discriminator
            call_body = struct.pack("<iI", 0x7F7F7F7F, 4) + b"\x00\x00\x00\x00"
        payload = rpc_hdr + call_body
    else:
        # ReplyHeader: relatedRequestId (24B SampleIdentity) + remoteEx (int32 = 0)
        rep_hdr = sample_id + struct.pack("<i", 0)
        if mode == "reply_cyclic_type_pair":
            # Return TypeIdentifierTypeObjectPair where CompleteTypeObject references its own hash
            pair = bytes([0xF2]) + AUTHENTIC_COMPLETE_HASH + b"\x00" + pad4(AUTHENTIC_COMPLETE_TYPE_OBJECT)
            ret_inner = struct.pack("<I", 1) + pair + struct.pack("<I", 0)
            payload = rep_hdr + struct.pack("<iI", 0x018252D3, len(ret_inner)) + ret_inner
        elif mode == "reply_unknown_exception_disc":
            rep_hdr_bad = sample_id + struct.pack("<i", 0x7FFFFFFF)
            payload = rep_hdr_bad + struct.pack("<iI", 0x77777777, 8) + b"\xff" * 8
        else:
            payload = rep_hdr + struct.pack("<iI", 0x018252D3, 8) + struct.pack("<II", 0, 0)

    if encap in (ENCAP_D_CDR2_LE, ENCAP_PL_CDR2_LE):
        payload = struct.pack("<I", len(payload)) + payload

    return build_rtps_builtin_data_packet(
        protocol_header_prefix=protocol_header_prefix,
        sender_guid_prefix=sender_guid_prefix,
        dest_guid_prefix=dest_guid_prefix,
        reader_entity_id=reader_eid,
        writer_entity_id=writer_eid,
        seq_num=seq_num,
        pl_body=pad4(payload),
        encapsulation_kind=encap,
        append_heartbeat=True,
        heartbeat_count=seq_num * 2,
    )


_S4_TARGET_WORKER = r"""
import faulthandler, json, sys, time, traceback
from pathlib import Path
faulthandler.enable()

import rclpy
from rclpy.event_handler import PublisherEventCallbacks, SubscriptionEventCallbacks
from rclpy.executors import MultiThreadedExecutor, SingleThreadedExecutor
from rclpy.node import Node
from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
from rcl_interfaces.msg import ParameterValue
from std_msgs.msg import Int32, String
from std_srvs.srv import Trigger
from type_description_interfaces.msg import TypeDescription


def snapshot_type_graph(node, watched_topics):
    snap = {
        "ts": round(time.monotonic(), 4),
        "topic_count": 0,
        "endpoints": [],
        "graph_errors": [],
    }
    try:
        topics = node.get_topic_names_and_types()
        snap["topic_count"] = len(topics)
        query_list = list(dict.fromkeys(list(watched_topics) + [t for t, _ in topics[:32]]))
        for tname in query_list:
            try:
                for inf in node.get_publishers_info_by_topic(tname)[:8]:
                    snap["endpoints"].append({
                        "role": "pub",
                        "topic": tname,
                        "type": str(inf.topic_type),
                        "type_hash": str(getattr(inf, "topic_type_hash", "")),
                        "node": str(inf.node_name),
                    })
                for inf in node.get_subscriptions_info_by_topic(tname)[:8]:
                    snap["endpoints"].append({
                        "role": "sub",
                        "topic": tname,
                        "type": str(inf.topic_type),
                        "type_hash": str(getattr(inf, "topic_type_hash", "")),
                        "node": str(inf.node_name),
                    })
            except Exception as q_exc:
                snap["graph_errors"].append(f"{tname}:{type(q_exc).__name__}:{q_exc}")
    except Exception as exc:
        snap["graph_errors"].append(f"topics:{type(exc).__name__}:{exc}")
    return snap


def main():
    cfg = json.loads(Path(sys.argv[1]).read_text())
    nonce = cfg["nonce"]
    base_topic = cfg["base_topic"]
    test_topic = cfg["test_topic"]
    complex_topic = cfg["complex_topic"]
    desc_topic = cfg["desc_topic"]
    out_topic = cfg["out_topic"]
    test_sub_type = cfg.get("test_sub_type", "string")
    exec_mode = cfg.get("executor_mode", "single_threaded")
    duration_sec = float(cfg.get("target_duration_sec", 3.1))

    rclpy.init()
    node_name = f"r2f_s4_target_{nonce[:8]}"
    # Default start_type_description_service=True in ROS 2 Jazzy exposes /<node>/get_type_description
    node = Node(node_name, enable_rosout=False, start_parameter_services=False)

    state = {
        "node_name": node_name,
        "base_rx": [],
        "test_rx": [],
        "complex_rx": 0,
        "desc_rx": [],
        "test_sub_matched": [],
        "out_pub_matched": [],
        "incompat_qos": [],
        "incompat_type": [],
        "churn_cycles": 0,
        "unhandled_errors": [],
    }
    dyn_entities = []

    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=16,
        reliability=ReliabilityPolicy.RELIABLE,
        durability=DurabilityPolicy.VOLATILE,
    )

    def make_sub_cb(tag):
        for omit_type_cb in (False, True):
            try:
                kw = {
                    "matched": lambda ev: state["test_sub_matched"].append(
                        [tag, int(ev.total_count), int(ev.current_count), int(ev.total_count_change)]
                    ),
                    "incompatible_qos": lambda ev: state["incompat_qos"].append(
                        [tag, int(ev.total_count), int(getattr(ev, "last_policy_kind", getattr(ev, "last_policy_id", 0)))]
                    ),
                }
                if not omit_type_cb:
                    kw["incompatible_type"] = lambda ev: state["incompat_type"].append([tag, int(ev.total_count)])
                return SubscriptionEventCallbacks(**kw)
            except Exception:
                continue
        return None

    def make_pub_cb(tag):
        for omit_type_cb in (False, True):
            try:
                kw = {
                    "matched": lambda ev: state["out_pub_matched"].append(
                        [tag, int(ev.total_count), int(ev.current_count), int(ev.total_count_change)]
                    ),
                    "incompatible_qos": lambda ev: state["incompat_qos"].append(
                        [tag, int(ev.total_count), int(getattr(ev, "last_policy_kind", getattr(ev, "last_policy_id", 0)))]
                    ),
                }
                if not omit_type_cb:
                    kw["incompatible_type"] = lambda ev: state["incompat_type"].append([tag, int(ev.total_count)])
                return PublisherEventCallbacks(**kw)
            except Exception:
                continue
        return None

    node.create_subscription(String, base_topic, lambda m: state["base_rx"].append(str(m.data)[:120]), qos)

    if test_sub_type == "int32":
        node.create_subscription(
            Int32,
            test_topic,
            lambda m: state["test_rx"].append(f"int32:{int(m.data)}"),
            qos,
            event_callbacks=make_sub_cb("test_sub"),
        )
    else:
        node.create_subscription(
            String,
            test_topic,
            lambda m: state["test_rx"].append(str(m.data)[:120]),
            qos,
            event_callbacks=make_sub_cb("test_sub"),
        )

    node.create_subscription(
        ParameterValue,
        complex_topic,
        lambda m: state.__setitem__("complex_rx", state["complex_rx"] + 1),
        qos,
        event_callbacks=make_sub_cb("complex_sub"),
    )
    node.create_subscription(
        TypeDescription,
        desc_topic,
        lambda m: state["desc_rx"].append([
            str(m.type_description.type_name)[:80],
            len(m.type_description.fields),
            len(m.referenced_type_descriptions),
        ]),
        qos,
        event_callbacks=make_sub_cb("desc_sub"),
    )
    out_pub = node.create_publisher(String, out_topic, qos, event_callbacks=make_pub_cb("out_pub"))

    def on_churn(req, resp):
        try:
            idx = state["churn_cycles"]
            state["churn_cycles"] = idx + 1
            p1 = node.create_publisher(ParameterValue, f"{complex_topic}_dyn_{idx % 3}", qos)
            s1 = node.create_subscription(TypeDescription, f"{desc_topic}_dyn_{idx % 3}", lambda _m: None, qos)
            dyn_entities.extend([p1, s1])
            while len(dyn_entities) > 2:
                ent = dyn_entities.pop(0)
                if ent.__class__.__name__.endswith("Publisher"):
                    node.destroy_publisher(ent)
                else:
                    node.destroy_subscription(ent)
            resp.success = True
            resp.message = f"churn:{state['churn_cycles']}"
        except Exception as exc:
            state["unhandled_errors"].append(f"churn:{type(exc).__name__}:{exc}")
            resp.success = False
            resp.message = str(exc)[:80]
        return resp

    node.create_service(Trigger, f"/{node_name}/churn_types", on_churn)

    executor = MultiThreadedExecutor(num_threads=3) if exec_mode == "multi_threaded" else SingleThreadedExecutor()
    executor.add_node(node)

    print(json.dumps({"event": "target_ready", "node_name": node_name}), flush=True)

    t_end = time.monotonic() + duration_sec
    next_pub = time.monotonic() + 0.25
    while time.monotonic() < t_end:
        try:
            executor.spin_once(timeout_sec=0.03)
            if time.monotonic() >= next_pub:
                out_pub.publish(String(data=f"OUT_{nonce[:6]}"))
                next_pub = time.monotonic() + 0.30
        except Exception as exc:
            state["unhandled_errors"].append(f"spin:{type(exc).__name__}:{exc}:{traceback.format_exc()[-240:]}")
            break

    watched = [base_topic, test_topic, complex_topic, desc_topic, out_topic] + list(cfg.get("extra_watched_topics") or [])
    state["graph_snapshot"] = snapshot_type_graph(node, watched)

    print(json.dumps({"event": "target_summary", "state": state}), flush=True)
    try:
        executor.shutdown(timeout_sec=0.4)
    except Exception:
        pass
    try:
        node.destroy_node()
        rclpy.shutdown()
    except Exception:
        pass


if __name__ == "__main__":
    main()
"""

_S4_PEER_WORKER = r"""
import faulthandler, json, sys, time, traceback
from pathlib import Path
faulthandler.enable()

import rclpy
from rclpy.node import Node
from rclpy.qos import DurabilityPolicy, HistoryPolicy, QoSProfile, ReliabilityPolicy
from rcl_interfaces.msg import ParameterType, ParameterValue
from std_msgs.msg import String
from std_srvs.srv import Trigger
from type_description_interfaces.msg import Field, FieldType, IndividualTypeDescription, TypeDescription
from type_description_interfaces.srv import GetTypeDescription


def build_cyclic_type_description_msg(mode: str) -> TypeDescription:
    msg = TypeDescription()
    msg.type_description.type_name = "r2f_pkg/msg/CyclicNode"
    f1 = Field()
    f1.name = "self_ref"
    f1.type.type_id = FieldType.FIELD_TYPE_NESTED_TYPE_UNBOUNDED_SEQUENCE if mode == "self_cycle" else 254
    f1.type.capacity = 0xFFFFFFFF if mode == "contradictory_capacity" else 0
    f1.type.string_capacity = 0xFFFFFFFF if mode == "contradictory_capacity" else 0
    f1.type.nested_type_name = "r2f_pkg/msg/CyclicNode" if mode == "self_cycle" else ("ns/" * 80 + "Leaf")
    f1.default_value = "default_x" * 16
    msg.type_description.fields.append(f1)

    ref_a = IndividualTypeDescription()
    ref_a.type_name = "r2f_pkg/msg/Alpha"
    fa = Field()
    fa.name = "beta_link"
    fa.type.type_id = FieldType.FIELD_TYPE_NESTED_TYPE
    fa.type.nested_type_name = "r2f_pkg/msg/Beta"
    ref_a.fields.append(fa)

    ref_b = IndividualTypeDescription()
    ref_b.type_name = "r2f_pkg/msg/Beta"
    fb = Field()
    fb.name = "alpha_link"
    fb.type.type_id = FieldType.FIELD_TYPE_NESTED_TYPE
    fb.type.nested_type_name = "r2f_pkg/msg/Alpha"
    ref_b.fields.append(fb)

    msg.referenced_type_descriptions.extend([ref_a, ref_b])
    return msg


def main():
    cfg = json.loads(Path(sys.argv[1]).read_text())
    nonce = cfg["nonce"]
    target_node_name = cfg["target_node_name"]
    base_topic = cfg["base_topic"]
    complex_topic = cfg["complex_topic"]
    desc_topic = cfg["desc_topic"]
    out_topic = cfg["out_topic"]

    rclpy.init()
    node = Node(f"r2f_s4_peer_{nonce[:8]}", enable_rosout=False, start_parameter_services=False)
    qos = QoSProfile(
        history=HistoryPolicy.KEEP_LAST,
        depth=16,
        reliability=ReliabilityPolicy.RELIABLE,
        durability=DurabilityPolicy.VOLATILE,
    )

    base_pub = node.create_publisher(String, base_topic, qos)
    out_sub = node.create_subscription(String, out_topic, lambda _m: None, qos)
    complex_pub = node.create_publisher(ParameterValue, complex_topic, qos)
    desc_pub = node.create_publisher(TypeDescription, desc_topic, qos)

    gtd_srv_name = f"/{target_node_name}/get_type_description"
    gtd_cli = node.create_client(GetTypeDescription, gtd_srv_name)
    churn_cli = node.create_client(Trigger, f"/{target_node_name}/churn_types")

    peer_errors = []
    discovered_hashes = {}

    t_wait = time.monotonic() + 2.2
    while base_pub.get_subscription_count() == 0 and time.monotonic() < t_wait:
        rclpy.spin_once(node, timeout_sec=0.03)
    time.sleep(0.08)

    base_pub.publish(String(data=f"SEED_{nonce}_0"))
    rclpy.spin_once(node, timeout_sec=0.03)

    # Capture authentic discovered RIHS01 type hashes from target's endpoints
    for tname in (base_topic, complex_topic, desc_topic):
        for inf in node.get_subscriptions_info_by_topic(tname):
            th = str(getattr(inf, "topic_type_hash", ""))
            if th:
                discovered_hashes[str(inf.topic_type)] = th

    print(json.dumps({
        "event": "seed_ready",
        "matched_base": int(base_pub.get_subscription_count()),
        "discovered_hashes": discovered_hashes,
    }), flush=True)

    # Optional complex ParameterValue & TypeDescription message stimuli
    if cfg.get("send_complex_samples"):
        for idx in range(int(cfg.get("complex_sample_count", 3))):
            pv = ParameterValue()
            pv.type = ParameterType.PARAMETER_STRING_ARRAY
            pv.string_array_value = [f"branch_{idx}", "nested_utf8_ok", "x" * 64]
            pv.integer_array_value = [idx, -1, (1 << 62)]
            pv.double_array_value = [0.5, -1e9]
            complex_pub.publish(pv)
            rclpy.spin_once(node, timeout_sec=0.02)

    if cfg.get("type_description_msg_mode"):
        td_msg = build_cyclic_type_description_msg(str(cfg["type_description_msg_mode"]))
        for _ in range(2):
            desc_pub.publish(td_msg)
            rclpy.spin_once(node, timeout_sec=0.02)

    gtd_results = []
    gtd_specs = list(cfg.get("gtd_requests") or [])
    if gtd_specs:
        srv_ready = gtd_cli.wait_for_service(timeout_sec=1.2)
        if not srv_ready:
            gtd_results.append({"tag": "wait_service", "timed_out": True, "error": "service_unavailable"})
        else:
            t_settle = time.monotonic() + 0.12
            while time.monotonic() < t_settle:
                rclpy.spin_once(node, timeout_sec=0.02)
            if cfg.get("concurrent_entity_churn"):
                churn_cli.wait_for_service(timeout_sec=0.6)
            pending = []
            for item in gtd_specs:
                if cfg.get("concurrent_entity_churn"):
                    churn_cli.call_async(Trigger.Request())
                req = GetTypeDescription.Request()
                t_name = str(item.get("type_name", ""))
                th_mode = str(item.get("hash_source", "literal"))
                if th_mode == "discovered_pv":
                    t_hash = discovered_hashes.get("rcl_interfaces/msg/ParameterValue", "")
                elif th_mode == "discovered_string":
                    t_hash = discovered_hashes.get("std_msgs/msg/String", "")
                elif th_mode == "discovered_typedesc":
                    t_hash = discovered_hashes.get("type_description_interfaces/msg/TypeDescription", "")
                else:
                    t_hash = str(item.get("type_hash", ""))
                req.type_name = t_name
                req.type_hash = t_hash
                req.include_type_sources = bool(item.get("include_type_sources", True))
                fut = gtd_cli.call_async(req)
                pending.append((item, t_name, t_hash, fut))

            deadline = time.monotonic() + 1.1
            while any(not f.done() for _, _, _, f in pending) and time.monotonic() < deadline:
                if cfg.get("concurrent_entity_churn"):
                    churn_cli.call_async(Trigger.Request())
                rclpy.spin_once(node, timeout_sec=0.02)

            for item, req_tname, req_thash, fut in pending:
                if not fut.done():
                    gtd_results.append({
                        "tag": str(item.get("tag", "gtd")),
                        "requested_type_name": req_tname,
                        "requested_type_hash": req_thash[:96],
                        "timed_out": True,
                    })
                else:
                    try:
                        res = fut.result()
                        ret_tname = str(res.type_description.type_description.type_name)
                        gtd_results.append({
                            "tag": str(item.get("tag", "gtd")),
                            "requested_type_name": req_tname,
                            "requested_type_hash": req_thash[:96],
                            "timed_out": False,
                            "successful": bool(res.successful),
                            "returned_type_name": ret_tname,
                            "failure_reason": str(res.failure_reason)[:140],
                            "fields_count": len(res.type_description.type_description.fields),
                            "sources_count": len(res.type_sources),
                            "expect_reject": bool(item.get("expect_reject", False)),
                        })
                    except Exception as exc:
                        peer_errors.append(f"gtd_res:{type(exc).__name__}:{exc}")

    for raw_cmd in sys.stdin:
        cmd = raw_cmd.strip()
        if cmd == "health":
            for i in range(3):
                base_pub.publish(String(data=f"HEALTH_{nonce}_{i}"))
                rclpy.spin_once(node, timeout_sec=0.025)
                time.sleep(0.03)
            gtd_health_ok = True
            str_hash = discovered_hashes.get("std_msgs/msg/String", "")
            same_rmw = cfg.get("rmw") == (cfg.get("peer_rmw") or cfg.get("rmw"))
            if same_rmw and str_hash and gtd_cli.wait_for_service(timeout_sec=0.5):
                rclpy.spin_once(node, timeout_sec=0.03)
                hreq = GetTypeDescription.Request()
                hreq.type_name = "std_msgs/msg/String"
                hreq.type_hash = str_hash
                hreq.include_type_sources = False
                hfut = gtd_cli.call_async(hreq)
                hw = time.monotonic() + 0.65
                while not hfut.done() and time.monotonic() < hw:
                    rclpy.spin_once(node, timeout_sec=0.02)
                gtd_health_ok = bool(hfut.done() and hfut.result() is not None and hfut.result().successful)
            print(json.dumps({
                "event": "peer_done",
                "gtd_results": gtd_results,
                "gtd_health_ok": gtd_health_ok,
                "peer_errors": peer_errors,
            }), flush=True)
            break
        elif cmd == "quit":
            break

    try:
        node.destroy_node()
        rclpy.shutdown()
    except Exception:
        pass


if __name__ == "__main__":
    main()
"""

_S4_NETNS_HARNESS = r"""
import hashlib, json, os, socket, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from r2f.runtime.rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_READER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_DEFAULT_UNICAST_LOCATOR,
    PID_ENDPOINT_GUID,
    PID_KEY_HASH,
    PID_PARTICIPANT_GUID,
    PID_PARTICIPANT_LEASE_DURATION,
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
from r2f.runtime.rtps_wire_carrier import (
    ENCAP_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_INLINE_QOS,
    FLAG_KEY_PRESENT,
    SUBMSG_DATA,
    SUBMSG_HEARTBEAT,
    SUBMSG_INFO_DST,
    _pack_seq_num,
    _signal_name,
    build_inline_qos,
)
from r2f.runtime.xtypes_schema_carrier import (
    AUTHENTIC_COMPLETE_HASH,
    AUTHENTIC_MINIMAL_HASH,
    ENCAP_D_CDR2_LE,
    ENCAP_PL_CDR2_LE,
    PID_DATA_REPRESENTATION,
    PID_TYPE_CONSISTENCY_ENFORCEMENT,
    PID_TYPE_INFORMATION,
    PID_TYPE_OBJECT,
    _S4_PEER_WORKER,
    _S4_TARGET_WORKER,
    build_typelookup_packet,
    build_xtypes_type_information,
    build_xtypes_type_object_pid,
    encode_data_representation_pid,
    encode_pl_cdr2_member,
    encode_ros2_user_data_typehash,
    encode_type_consistency_pid,
    encode_type_identifier_with_size,
    pad4,
)


def sample_proc(pid):
    if pid is None:
        return None
    sp = Path(f"/proc/{pid}/status")
    if not sp.exists():
        return None
    out = {}
    try:
        for line in sp.read_text().splitlines():
            if line.startswith(("VmRSS:", "VmSize:", "Threads:")):
                k, v = line.split(":", 1)
                parts = v.strip().split()
                if parts and parts[0].isdigit():
                    out[k] = int(parts[0])
        fd_dir = Path(f"/proc/{pid}/fd")
        if fd_dir.exists():
            out["fd_count"] = len(list(fd_dir.iterdir()))
        st = Path(f"/proc/{pid}/stat").read_text()
        rp = st.rfind(")")
        if rp > 0:
            fields = st[rp + 2:].split()
            if len(fields) > 13:
                out["cpu_ticks"] = int(fields[11]) + int(fields[12])
    except OSError:
        return None
    return out


def env_for_rmw(base_env, rmw, fastdds_xml_path, malloc_perturb=42):
    env = dict(base_env)
    env["RMW_IMPLEMENTATION"] = rmw
    if rmw == "rmw_fastrtps_cpp":
        env["FASTDDS_DEFAULT_PROFILES_FILE"] = fastdds_xml_path
        env["FASTRTPS_DEFAULT_PROFILES_FILE"] = fastdds_xml_path
    else:
        env.pop("FASTDDS_DEFAULT_PROFILES_FILE", None)
        env.pop("FASTRTPS_DEFAULT_PROFILES_FILE", None)
    if malloc_perturb is not None:
        env["MALLOC_PERTURB_"] = str(malloc_perturb)
    return env


def make_synth_prefix(peer_prefix: bytes, slot: int) -> bytes:
    # Preserve authentic vendor prefix bytes [0:4] while creating an isolated synthetic GuidPrefix
    seed = hashlib.sha256(peer_prefix + f":s4_synth:{slot}".encode("ascii")).digest()
    return peer_prefix[:4] + seed[:8]


def clone_spdp_params(base_params, synth_prefix: bytes) -> list[tuple[int, bytes]]:
    out = []
    seen_guid = False
    for pid, val in base_params:
        if pid in (PID_PARTICIPANT_GUID, PID_KEY_HASH):
            out.append((pid, synth_prefix + ENTITY_PARTICIPANT))
            if pid == PID_PARTICIPANT_GUID:
                seen_guid = True
        elif pid == PID_PARTICIPANT_LEASE_DURATION:
            out.append((pid, struct.pack("<iI", 20, 0)))
        else:
            out.append((pid, val))
    if not seen_guid:
        out.insert(0, (PID_PARTICIPANT_GUID, synth_prefix + ENTITY_PARTICIPANT))
    return out


def clone_sedp_params(
    base_tpl,
    synth_prefix: bytes,
    endpoint_eid: bytes,
    dds_topic: bytes,
    *,
    dds_type: bytes | None = None,
    replace_pids: dict[int, bytes] | None = None,
    extra_pids: list[tuple[int, bytes]] | None = None,
) -> list[tuple[int, bytes]]:
    rep = dict(replace_pids or {})
    ep_guid = synth_prefix + endpoint_eid
    out = []
    seen = set()
    for pid, val in base_tpl.parameters:
        if pid in (PID_ENDPOINT_GUID, PID_KEY_HASH):
            out.append((pid, ep_guid))
            seen.add(pid)
        elif pid == PID_PARTICIPANT_GUID:
            out.append((pid, synth_prefix + ENTITY_PARTICIPANT))
            seen.add(pid)
        elif pid == PID_TOPIC_NAME:
            out.append((pid, cdr_string_param(dds_topic)))
            seen.add(pid)
        elif pid == PID_TYPE_NAME and dds_type is not None:
            out.append((pid, cdr_string_param(dds_type)))
            seen.add(pid)
        elif pid in rep:
            out.append((pid, rep[pid]))
            seen.add(pid)
        else:
            out.append((pid, val))
    if PID_ENDPOINT_GUID not in seen:
        out.insert(0, (PID_ENDPOINT_GUID, ep_guid))
    if PID_TOPIC_NAME not in seen:
        out.append((PID_TOPIC_NAME, cdr_string_param(dds_topic)))
    for pid, val in rep.items():
        if pid not in seen:
            out.append((pid, val))
    if extra_pids:
        out.extend(extra_pids)
    return out


def build_type_info_from_step(ti_cfg: dict) -> bytes:
    mode = str(ti_cfg.get("mode", "authentic"))
    if mode == "must_understand_unknown_member":
        unk = encode_pl_cdr2_member(
            int(ti_cfg.get("unknown_member_id", 0x0FFF)),
            bytes.fromhex(ti_cfg.get("unknown_body_hex", "123456789abcdef0")),
            must_understand=True,
            lc=int(ti_cfg.get("lc", 4)),
            nextint_override=ti_cfg.get("nextint_override"),
        )
        return build_xtypes_type_information(prepend_members=[unk])
    if mode == "invalid_lc_length_mismatch":
        unk = encode_pl_cdr2_member(0x0EE1, b"\xaa\xbb\xcc\xdd", must_understand=True, lc=7, nextint_override=0x00010000)
        return build_xtypes_type_information(prepend_members=[unk])
    if mode == "omit_required_minimal":
        return build_xtypes_type_information(include_minimal=False, include_complete=True)
    if mode == "duplicate_and_reorder_members":
        return build_xtypes_type_information(duplicate_minimal=True, reorder_complete_first=True)
    if mode == "invalid_equivalence_kind":
        return build_xtypes_type_information(min_ek=0xFE, comp_ek=0x00)
    if mode == "huge_dependent_count":
        self_dep = encode_type_identifier_with_size(0xF1, AUTHENTIC_MINIMAL_HASH, 56)
        return build_xtypes_type_information(min_dep_count=0x3FFFFFFF, min_deps=[self_dep])
    if mode == "cyclic_self_dependency":
        self_min = encode_type_identifier_with_size(0xF1, AUTHENTIC_MINIMAL_HASH, 56)
        self_comp = encode_type_identifier_with_size(0xF2, AUTHENTIC_COMPLETE_HASH, 88)
        return build_xtypes_type_information(
            min_dep_count=2,
            min_deps=[self_min, self_comp],
            comp_dep_count=2,
            comp_deps=[self_comp, self_min],
        )
    if mode == "truncated_dheader":
        return build_xtypes_type_information(outer_dheader_override=0x00002000, truncate_to=28)
    return build_xtypes_type_information()


def build_user_cdr_data_packet(
    hdr_prefix: bytes,
    sender_prefix: bytes,
    dest_prefix: bytes,
    writer_eid: bytes,
    seq_num: int,
    payload_mode: str,
    text_value: str,
) -> bytes:
    if payload_mode == "raw_int64_mismatch":
        # Binary payload incompatible with std_msgs::String (claims 0xFFFFFFF0 string length or non-string struct bytes)
        cdr = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<II", 5, 0x41424344) + b"\x00\x00\x00\x00"
    else:
        raw_s = text_value.encode("utf-8") + b"\x00"
        cdr = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", len(raw_s)) + pad4(raw_s)
    dbody = (
        struct.pack("<HH", 0, 16)
        + b"\x00\x00\x00\x00"
        + writer_eid
        + _pack_seq_num(seq_num, "<")
        + cdr
    )
    hb_body = b"\x00\x00\x00\x00" + writer_eid + _pack_seq_num(1, "<") + _pack_seq_num(seq_num, "<") + struct.pack("<i", seq_num * 2)
    info_dst = struct.pack("<BBH", SUBMSG_INFO_DST, FLAG_ENDIAN_LE, 12) + dest_prefix[:12]
    hb_sm = struct.pack("<BBH", SUBMSG_HEARTBEAT, FLAG_ENDIAN_LE, len(hb_body)) + hb_body
    data_sm = struct.pack("<BBH", SUBMSG_DATA, FLAG_ENDIAN_LE | FLAG_DATA_PRESENT, len(dbody)) + dbody
    return hdr_prefix[:8] + sender_prefix[:12] + info_dst + hb_sm + data_sm


def main():
    spec = json.loads(Path(sys.argv[2]).read_text())
    result_path = Path(sys.argv[3])
    fastdds_xml = sys.argv[4]

    target_rmw = spec["rmw"]
    peer_rmw = spec.get("peer_rmw") or target_rmw
    dom = int(os.environ.get("ROS_DOMAIN_ID", "0"))
    spdp_mc_port = 7400 + 250 * dom
    malloc_perturb = spec.get("malloc_perturb", 42)
    mutation_spec = spec["mutation_spec"]

    spdp_by_gp = {}
    sedp_pub_tpls = []
    sedp_sub_tpls = []
    sniff_lock = threading.Lock()
    stop_sniff = threading.Event()
    sniff_errors = []

    def sniff_loop():
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            s.bind(("lo", 0))
            s.settimeout(0.04)
        except OSError as exc:
            sniff_errors.append(f"{type(exc).__name__}: {exc}")
            return
        try:
            while not stop_sniff.is_set():
                try:
                    fr = s.recv(65535)
                except socket.timeout:
                    continue
                if len(fr) < 42 or struct.unpack("!H", fr[12:14])[0] != 0x0800 or fr[23] != 17:
                    continue
                uo = 14 + (fr[14] & 0x0F) * 4
                if uo + 8 > len(fr):
                    continue
                sp, dp, ul, _ = struct.unpack("!HHHH", fr[uo : uo + 8])
                pay = fr[uo + 8 : uo + ul]
                if not pay.startswith(b"RTPS"):
                    continue
                tpl = parse_rtps_builtin_packet(pay, src_port=sp, dst_port=dp)
                if tpl is None:
                    continue
                with sniff_lock:
                    if tpl.writer_entity_id == ENTITY_SPDP_WRITER:
                        spdp_by_gp[tpl.guid_prefix] = tpl
                    elif tpl.writer_entity_id == ENTITY_SEDP_PUB_WRITER:
                        sedp_pub_tpls.append(tpl)
                    elif tpl.writer_entity_id == ENTITY_SEDP_SUB_WRITER:
                        sedp_sub_tpls.append(tpl)
        finally:
            s.close()

    sniffer = threading.Thread(target=sniff_loop, daemon=True)
    sniffer.start()

    target_cfg_f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    target_cfg_data = dict(spec)
    target_cfg_data.update(mutation_spec.get("target_overrides") or {})
    target_cfg_f.write(json.dumps(target_cfg_data))
    target_cfg_f.close()

    t_err_f = tempfile.TemporaryFile("w+b")
    p_err_f = tempfile.TemporaryFile("w+b")

    p_target = subprocess.Popen(
        [sys.executable, "-c", _S4_TARGET_WORKER, target_cfg_f.name],
        stdout=subprocess.PIPE,
        stderr=t_err_f,
        text=True,
        env=env_for_rmw(os.environ, target_rmw, fastdds_xml, malloc_perturb),
    )

    target_ready_line = p_target.stdout.readline().strip()
    target_ready_info = json.loads(target_ready_line) if target_ready_line.startswith("{") else {}
    target_node_name = target_ready_info.get("node_name", f"r2f_s4_target_{spec['nonce'][:8]}")

    proc_pre = sample_proc(p_target.pid)
    proc_peak = dict(proc_pre or {})

    def update_peak():
        cur = sample_proc(p_target.pid)
        if cur:
            for k in ("VmRSS", "VmSize", "fd_count", "cpu_ticks", "Threads"):
                if k in cur:
                    proc_peak[k] = max(int(proc_peak.get(k, 0)), int(cur[k]))
        return cur

    peer_cfg_data = dict(target_cfg_data)
    peer_cfg_data["target_node_name"] = target_node_name
    peer_cfg_data.update(mutation_spec.get("peer_config") or {})
    peer_cfg_f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    peer_cfg_f.write(json.dumps(peer_cfg_data))
    peer_cfg_f.close()

    p_peer = subprocess.Popen(
        [sys.executable, "-c", _S4_PEER_WORKER, peer_cfg_f.name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=p_err_f,
        text=True,
        env=env_for_rmw(os.environ, peer_rmw, fastdds_xml, malloc_perturb),
    )

    seed_line = p_peer.stdout.readline().strip()
    seed_info = json.loads(seed_line) if seed_line.startswith("{") else {}

    t_tpl_wait = time.monotonic() + 1.0
    while time.monotonic() < t_tpl_wait:
        with sniff_lock:
            if len(spdp_by_gp) >= 2 and sedp_pub_tpls and sedp_sub_tpls:
                break
        time.sleep(0.03)

    with sniff_lock:
        spdp_items = list(spdp_by_gp.values())
        pub_tpl_list = list(sedp_pub_tpls)
        sub_tpl_list = list(sedp_sub_tpls)

    wire_receipts = []
    wire_steps = list(mutation_spec.get("wire_steps") or [])
    templates_captured = len(spdp_items) >= 2 and len(pub_tpl_list) >= 1

    if templates_captured and wire_steps:
        # Identify peer vs target SPDP templates using base_topic publisher SEDP template
        base_dds = ("rt" + spec["base_topic"]).encode("ascii")
        peer_pub_tpl = next(
            (t for t in pub_tpl_list if any(pid == PID_TOPIC_NAME and base_dds in val for pid, val in t.parameters)),
            pub_tpl_list[0],
        )
        peer_gp = peer_pub_tpl.guid_prefix
        target_spdp = next((s for s in spdp_items if s.guid_prefix != peer_gp), spdp_items[0])
        peer_spdp = next((s for s in spdp_items if s.guid_prefix == peer_gp), spdp_items[-1])
        peer_sub_tpl = next(
            (t for t in sub_tpl_list if t.guid_prefix == peer_gp),
            sub_tpl_list[0] if sub_tpl_list else peer_pub_tpl,
        )

        target_meta_uc = extract_metatraffic_unicast_port(target_spdp.parameters, spdp_mc_port + 10)
        target_user_uc = target_meta_uc + 1
        for pid, val in target_spdp.parameters:
            if pid == PID_DEFAULT_UNICAST_LOCATOR and len(val) >= 24:
                kind_loc, port_loc = struct.unpack("<iI", val[:8])
                if kind_loc in (1, 2) and 1024 <= port_loc <= 65535:
                    target_user_uc = int(port_loc)
                    break

        seq_counters = {}
        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            usock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("127.0.0.1"))
        except OSError:
            pass
        try:
            for step in wire_steps:
                skind = str(step["kind"])
                slot = int(step.get("slot", 1))
                synth_gp = make_synth_prefix(peer_gp, slot)
                hdr_p = peer_spdp.header[:8]
                pkt_list = []

                if skind == "spdp_announce":
                    sp_params = clone_spdp_params(peer_spdp.parameters, synth_gp)
                    sn = seq_counters.get((slot, "spdp"), 0) + 1
                    seq_counters[(slot, "spdp")] = sn
                    pkt = build_rtps_builtin_data_packet(
                        protocol_header_prefix=hdr_p,
                        sender_guid_prefix=synth_gp,
                        dest_guid_prefix=None,
                        reader_entity_id=ENTITY_SPDP_READER,
                        writer_entity_id=ENTITY_SPDP_WRITER,
                        seq_num=sn,
                        pl_body=encode_parameter_list(sp_params),
                    )
                    pkt_list.append((pkt, ("127.0.0.1", spdp_mc_port), "SPDP_PORT"))
                    pkt_list.append((pkt, ("127.0.0.1", target_meta_uc), "SPDP_UC"))

                elif skind in ("sedp_pub_xtypes", "sedp_sub_xtypes"):
                    is_pub = skind == "sedp_pub_xtypes"
                    base_tpl = peer_pub_tpl if is_pub else peer_sub_tpl
                    eid = bytes.fromhex(step.get("eid_hex", "00004103" if is_pub else "00004204"))
                    topic_str = str(step.get("topic") or (spec["test_topic"] if is_pub else spec["out_topic"]))
                    dds_topic = ("rt" + topic_str).encode("utf-8", "surrogateescape")
                    dds_type = (
                        str(step["dds_type"]).encode("utf-8")
                        if step.get("dds_type")
                        else None
                    )
                    rep_map = {}
                    extra_pids = []
                    if "user_data_typehash_hex" in step:
                        rep_map[PID_USER_DATA] = encode_ros2_user_data_typehash(
                            bytes.fromhex(step["user_data_typehash_hex"])
                        )
                    elif "user_data_typehash" in step:
                        rep_map[PID_USER_DATA] = encode_ros2_user_data_typehash(
                            str(step["user_data_typehash"]).encode("utf-8")
                        )
                    if "data_representation" in step:
                        rep_map[PID_DATA_REPRESENTATION] = encode_data_representation_pid(
                            list(step["data_representation"])
                        )
                    if "type_consistency" in step:
                        tc = dict(step["type_consistency"])
                        rep_map[PID_TYPE_CONSISTENCY_ENFORCEMENT] = encode_type_consistency_pid(
                            int(tc.get("kind", 0)),
                            ignore_sequence_bounds=bool(tc.get("ignore_sequence_bounds", False)),
                            ignore_string_bounds=bool(tc.get("ignore_string_bounds", False)),
                            ignore_member_names=bool(tc.get("ignore_member_names", False)),
                            prevent_type_widening=bool(tc.get("prevent_type_widening", True)),
                            force_type_validation=bool(tc.get("force_type_validation", True)),
                        )
                    if "type_info" in step:
                        ti_bytes = build_type_info_from_step(dict(step["type_info"]))
                        rep_map[PID_TYPE_INFORMATION] = ti_bytes
                        if step["type_info"].get("duplicate_pid"):
                            extra_pids.append((PID_TYPE_INFORMATION, ti_bytes))
                    if "type_object_mode" in step:
                        rep_map[PID_TYPE_OBJECT] = build_xtypes_type_object_pid(str(step["type_object_mode"]))

                    params = clone_sedp_params(
                        base_tpl,
                        synth_gp,
                        eid,
                        dds_topic,
                        dds_type=dds_type,
                        replace_pids=rep_map,
                        extra_pids=extra_pids,
                    )
                    wkey = (slot, "sedp_pub" if is_pub else "sedp_sub")
                    sn = seq_counters.get(wkey, 0) + 1
                    seq_counters[wkey] = sn
                    pkt = build_rtps_builtin_data_packet(
                        protocol_header_prefix=hdr_p,
                        sender_guid_prefix=synth_gp,
                        dest_guid_prefix=target_spdp.guid_prefix,
                        reader_entity_id=ENTITY_SEDP_PUB_READER if is_pub else ENTITY_SEDP_SUB_READER,
                        writer_entity_id=ENTITY_SEDP_PUB_WRITER if is_pub else ENTITY_SEDP_SUB_WRITER,
                        seq_num=sn,
                        pl_body=encode_parameter_list(params),
                        append_heartbeat=True,
                        heartbeat_count=sn * 2,
                    )
                    pkt_list.append((pkt, ("127.0.0.1", target_meta_uc), skind.upper()))

                elif skind in ("typelookup_req", "typelookup_rep"):
                    is_rep = skind == "typelookup_rep"
                    wkey = (slot, skind)
                    sn = seq_counters.get(wkey, 0) + 1
                    seq_counters[wkey] = sn
                    enc_name = str(step.get("encap", "cdr_le"))
                    enc_b = ENCAP_PL_CDR2_LE if enc_name == "pl_cdr2" else (ENCAP_D_CDR2_LE if enc_name == "d_cdr2" else ENCAP_CDR_LE)
                    pkt = build_typelookup_packet(
                        protocol_header_prefix=hdr_p,
                        sender_guid_prefix=synth_gp,
                        dest_guid_prefix=target_spdp.guid_prefix,
                        is_reply=is_rep,
                        mode=str(step.get("mode", "get_types_valid")),
                        seq_num=sn,
                        encap=enc_b,
                    )
                    pkt_list.append((pkt, ("127.0.0.1", target_meta_uc), skind.upper()))

                elif skind == "user_data_cdr":
                    eid = bytes.fromhex(step.get("eid_hex", "00004103"))
                    wkey = (slot, f"user_{eid.hex()}")
                    sn = seq_counters.get(wkey, 0) + 1
                    seq_counters[wkey] = sn
                    pkt = build_user_cdr_data_packet(
                        hdr_p,
                        synth_gp,
                        target_spdp.guid_prefix,
                        eid,
                        sn,
                        str(step.get("payload_mode", "string")),
                        str(step.get("text", f"S4_WIRE_{spec['nonce'][:6]}")),
                    )
                    pkt_list.append((pkt, ("127.0.0.1", target_user_uc), "USER_CDR"))

                elif skind == "spdp_dispose":
                    sn = seq_counters.get((slot, "spdp"), 1) + 1
                    seq_counters[(slot, "spdp")] = sn
                    iqos = build_inline_qos([
                        (PID_PARTICIPANT_GUID, synth_gp + ENTITY_PARTICIPANT),
                        (PID_KEY_HASH, synth_gp + ENTITY_PARTICIPANT),
                        (PID_STATUS_INFO, b"\x00\x00\x00\x03"),
                    ])
                    pkt = build_rtps_builtin_data_packet(
                        protocol_header_prefix=hdr_p,
                        sender_guid_prefix=synth_gp,
                        dest_guid_prefix=target_spdp.guid_prefix,
                        reader_entity_id=ENTITY_SPDP_READER,
                        writer_entity_id=ENTITY_SPDP_WRITER,
                        seq_num=sn,
                        pl_body=b"",
                        data_flags=FLAG_ENDIAN_LE | FLAG_INLINE_QOS,
                        inline_qos=iqos,
                    )
                    pkt_list.append((pkt, ("127.0.0.1", target_meta_uc), "SPDP_DISPOSE"))

                for raw_pkt, addr, label in pkt_list:
                    usock.sendto(raw_pkt, addr)
                    wire_receipts.append({
                        "kind": label,
                        "dst_port": addr[1],
                        "len": len(raw_pkt),
                        "sha256": hashlib.sha256(raw_pkt).hexdigest(),
                    })
                update_peak()
                delay_ms = float(step.get("delay_ms", 45.0))
                if delay_ms > 0:
                    time.sleep(delay_ms / 1000.0)
        finally:
            usock.close()

    time.sleep(float(spec.get("post_stimulus_settle_sec", 0.20)))
    update_peak()

    peer_done_info = {}
    try:
        if p_peer.poll() is None:
            p_peer.stdin.write("health\n")
            p_peer.stdin.flush()
            pline = p_peer.stdout.readline().strip()
            if pline.startswith("{"):
                peer_done_info = json.loads(pline)
            p_peer.stdin.write("quit\n")
            p_peer.stdin.flush()
        p_peer.wait(timeout=2.5)
    except Exception:
        p_peer.kill()
        p_peer.wait(timeout=1.0)

    target_timed_out = False
    target_summary = {}
    try:
        rem_out, _ = p_target.communicate(timeout=4.2)
        for ln in (rem_out or "").splitlines():
            ln = ln.strip()
            if ln.startswith("{"):
                obj = json.loads(ln)
                if obj.get("event") == "target_summary":
                    target_summary = obj.get("state") or {}
    except subprocess.TimeoutExpired:
        target_timed_out = True
        update_peak()
        p_target.kill()
        rem_out, _ = p_target.communicate(timeout=1.0)
        for ln in (rem_out or "").splitlines():
            if ln.strip().startswith("{"):
                obj = json.loads(ln.strip())
                if obj.get("event") == "target_summary":
                    target_summary = obj.get("state") or {}

    stop_sniff.set()
    sniffer.join(timeout=0.3)

    t_err_f.seek(0)
    p_err_f.seek(0)
    full_terr = t_err_f.read().decode("utf-8", "replace")
    target_stderr = (full_terr[:1400] + "\n...\n" + full_terr[-1800:]) if len(full_terr) > 3200 else full_terr
    peer_stderr = p_err_f.read().decode("utf-8", "replace")[-1200:]
    t_err_f.close()
    p_err_f.close()
    os.unlink(target_cfg_f.name)
    os.unlink(peer_cfg_f.name)

    rc = p_target.returncode
    sig = _signal_name(rc) if (rc is not None and rc < 0 and not target_timed_out) else None

    result = {
        "rmw": target_rmw,
        "peer_rmw": peer_rmw,
        "domain_id": dom,
        "target_ready": bool(target_ready_info.get("event") == "target_ready"),
        "seed_ready": bool(seed_info.get("event") == "seed_ready"),
        "matched_base": int(seed_info.get("matched_base", 0)),
        "discovered_hashes": seed_info.get("discovered_hashes") or {},
        "templates_captured": bool(templates_captured),
        "sniff_errors": sniff_errors,
        "wire_packet_count": len(wire_receipts),
        "wire_receipts": wire_receipts[:24],
        "gtd_results": peer_done_info.get("gtd_results") or [],
        "gtd_health_ok": bool(peer_done_info.get("gtd_health_ok", True)),
        "peer_errors": peer_done_info.get("peer_errors") or [],
        "peer_rc": p_peer.returncode,
        "target_rc": rc,
        "target_signal": sig,
        "target_timed_out": target_timed_out,
        "target_summary": target_summary,
        "target_stderr": target_stderr,
        "peer_stderr": peer_stderr,
        "proc_pre": proc_pre or {},
        "proc_peak": proc_peak or {},
    }
    result_path.write_text(json.dumps(result))


if __name__ == "__main__":
    main()
"""


class XTypesSchemaCarrier:
    """Pure external loopback carrier for S4 XTypes schema, TypeLookup, RIHS01 & GetTypeDescription tests."""

    carrier_id = "xtypes_schema_loopback"

    def __init__(self, *, src_root: Path | None = None) -> None:
        self._src_root = Path(src_root or Path(__file__).resolve().parents[2])

    def supports(self, scenario: Any) -> bool:
        target_id = getattr(scenario, "target_id", "")
        return isinstance(target_id, str) and target_id.startswith("xtypes.")

    def accepts(self, scenario: Any) -> bool:
        return self.supports(scenario)

    def apply(
        self,
        scenario: Any,
        prepared: Mapping[str, Any],
        *,
        execution: Mapping[str, Any],
    ) -> dict[str, Any]:
        out_dir = Path(execution["output_dir"]).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        spec = dict(prepared)
        spec["rmw"] = str(execution["rmw"])
        spec["peer_rmw"] = str(prepared.get("peer_rmw") or execution.get("peer_rmw") or execution["rmw"])
        if "target_duration_sec" in execution and "target_duration_sec" not in spec:
            spec["target_duration_sec"] = float(execution["target_duration_sec"])
        if "malloc_perturb" in execution and execution["malloc_perturb"] is not None:
            spec["malloc_perturb"] = execution["malloc_perturb"]
        raw = self.execute_xtypes_case(
            spec,
            domain_id=int(execution.get("domain_id", 160)),
            ros_setup=str(execution.get("ros_setup", "/opt/ros/jazzy/setup.bash")),
            timeout_sec=float(execution.get("timeout_sec", 12.0)),
        )
        raw_path = out_dir / "raw.json"
        raw_bytes = (json.dumps(raw, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "raw": raw,
            "raw_path": str(raw_path),
            "raw_sha256": _sha256_bytes(raw_bytes),
        }

    def execute_xtypes_case(
        self,
        spec: Mapping[str, Any],
        *,
        domain_id: int = 160,
        ros_setup: str = "/opt/ros/jazzy/setup.bash",
        timeout_sec: float = 12.0,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="r2f_s4_") as tmp:
            tmp_dir = Path(tmp)
            spec_path = tmp_dir / "spec.json"
            res_path = tmp_dir / "result.json"
            xml_path = tmp_dir / "fastdds_udpv4.xml"
            harness_path = tmp_dir / "harness.py"

            spec_path.write_text(json.dumps(dict(spec)))
            xml_path.write_text(_FASTDDS_UDPV4_XML)
            harness_path.write_text(_S4_NETNS_HARNESS)

            env = dict(os.environ)
            env["ROS_DOMAIN_ID"] = str(domain_id)
            env["ROS_AUTOMATIC_DISCOVERY_RANGE"] = "SUBNET"

            py_bin = "/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
            inner_cmd = (
                "ip link set lo up && ip link set lo multicast on && "
                f"source {ros_setup} && "
                f"{py_bin} {harness_path} {self._src_root} {spec_path} {res_path} {xml_path}"
            )
            cmd = ["unshare", "-Urn", "bash", "-c", inner_cmd]

            outer_timed_out = False
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            try:
                out_s, err_s = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                outer_timed_out = True
                proc.kill()
                out_s, err_s = proc.communicate(timeout=1.5)

            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            if res_path.exists():
                payload = json.loads(res_path.read_text())
                payload["carrier_id"] = self.carrier_id
                payload["elapsed_ms"] = elapsed_ms
                payload["outer_timed_out"] = outer_timed_out
                return payload

            return {
                "carrier_id": self.carrier_id,
                "rmw": str(spec.get("rmw", "")),
                "peer_rmw": str(spec.get("peer_rmw") or spec.get("rmw", "")),
                "domain_id": domain_id,
                "elapsed_ms": elapsed_ms,
                "outer_timed_out": outer_timed_out,
                "target_ready": False,
                "seed_ready": False,
                "templates_captured": False,
                "harness_rc": proc.returncode,
                "harness_stdout": (out_s or "")[-1200:],
                "harness_stderr": (err_s or "")[-1600:],
                "peer_errors": [f"harness_failed:rc={proc.returncode}:timed_out={outer_timed_out}"],
            }
