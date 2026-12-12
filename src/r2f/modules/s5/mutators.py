"""S5_WIRE_CDR_PAYLOAD 3-layer mutator catalog mapped strictly to DDS_three S5.B1-S5.B5.

Supports:
- Depth-1 deterministic taxonomy operators across 10 zero-compile Jazzy built-in
  messages + optional client-only KeyedWString (@key + wstring)
- Depth-2+ composable 3-layer mutations (Layer 1 Scenario/Type/QoS -> Layer 2
  RTPS DATA/DATA_FRAG/InlineQoS -> Layer 3 XCDR1/XCDR2 & template field tampering)
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass
from typing import Any, Mapping

from r2f.runtime.rtps_wire_carrier import (
    ENCAP_CDR2_LE,
    ENCAP_CDR_BE,
    ENCAP_CDR_LE,
    ENCAP_D_CDR2_LE,
    ENCAP_PL_CDR2_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_FRAG_KEY_PRESENT,
    FLAG_INLINE_QOS,
    FLAG_KEY_PRESENT,
    PID_KEY_HASH,
    PID_STATUS_INFO,
    RtpsDataTemplate,
    build_inline_qos,
    build_rtps_data_frag_packets,
    build_rtps_data_packet,
    has_client_idl_overlay,
)
from .targets import WIRE_CDR_BOUNDS_TARGET, WIRE_CDR_INTEROP_TARGET


def _cdr_string(text: bytes, endian: str = "<") -> bytes:
    """Encode a NUL-terminated CDR string with 4-byte length prefix."""
    raw = text if text.endswith(b"\x00") else (text + b"\x00")
    return struct.pack(endian + "I", len(raw)) + raw


def _pad4(buf: bytes) -> bytes:
    rem = len(buf) % 4
    return buf if rem == 0 else buf + (b"\x00" * (4 - rem))


def _pad8(buf: bytes) -> bytes:
    rem = len(buf) % 8
    return buf if rem == 0 else buf + (b"\x00" * (8 - rem))


@dataclass(frozen=True)
class S5Operator:
    operator_id: str
    family: str
    target_id: str
    msg_type: str
    description: str
    capabilities: tuple[str, ...] = ()
    expect_invalid: bool = True
    reliability: str = "reliable"
    mode: str = "single_shot"
    pub_variant: str = "normal"
    requires_client_idl: bool = False


S5_OPERATORS: dict[str, S5Operator] = {
    op.operator_id: op
    for op in (
        # ==================== S5.B1: Layout / Endianness / XCDR2 / Padding / Cross-RMW ====================
        S5Operator(
            operator_id="b1.encap_cdr_be_mismatch",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Flip encapsulation to CDR_BE while keeping LE string length (swapped huge length).",
            capabilities=("S5.B1.encap_cdr_be",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_cdr_be_valid",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Valid CDR_BE encoded String payload for cross-RMW endianness interop check.",
            capabilities=("S5.B1.encap_cdr_be",),
            expect_invalid=False,
        ),
        S5Operator(
            operator_id="b1.encap_xcdr2_mismatch",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Switch encapsulation kind to XCDR2_LE (0x0007) with CDR1 payload.",
            capabilities=("S5.B1.encap_xcdr2",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_unknown_kind",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Unknown CDR encapsulation kind (0xFFFE) with String payload.",
            capabilities=("S5.B1.encap_unknown",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.padding_misaligned_options",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Corrupt encapsulation padding options (0x0003) and unaligned 3-byte tail.",
            capabilities=("S5.B1.alignment_padding",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_dcdr2_dheader_overflow",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="FieldType",
            description="Delimited XCDR2 (D_CDR2_LE 0x0009) with DHEADER=0x7FFFFFFF and truncated FieldType.",
            capabilities=("S5.B1.encap_dcdr2_plcdr2", "S5.B2.dheader_emheader_bounds"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_plcdr2_emheader_bad",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="PL_CDR2_LE (0x000B) with must_understand=1, LC=4 EMHEADER declaring 0x7FFFFFFF member.",
            capabilities=("S5.B1.encap_dcdr2_plcdr2", "S5.B2.dheader_emheader_bounds"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.fieldtype_8b_align_corrupt",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="FieldType",
            description="FieldType with misaligned 8-byte uint64 boundary and truncated nested_type_name.",
            capabilities=("S5.B1.alignment_padding", "S5.B2.payload_truncation"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_xcdr2_uint8array",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="UInt8MultiArray",
            description="UInt8MultiArray carrying XCDR2_LE (0x0007) encapsulation header mismatch with trailing bytes.",
            capabilities=("S5.B1.xcdr2_encap", "S5.B2.seq_len_overflow"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_dcdr2_fieldtype_corrupt",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="FieldType",
            description="FieldType carrying D_CDR2_LE (0x0009) encapsulation header mismatch over CDR1 payload.",
            capabilities=("S5.B1.xcdr2_encap", "S5.B1.alignment_padding"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.cross_rmw_roundtrip_node_info",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="NodeEntitiesInfo",
            description="Positive cross-RMW round-trip of max-bound 256B NodeEntitiesInfo (Fast DDS <-> Cyclone DDS).",
            capabilities=("S5.B1.cross_rmw_roundtrip", "S5.B2.bounded_string"),
            expect_invalid=False,
            mode="cross_rmw_roundtrip",
            pub_variant="max_bound",
        ),
        S5Operator(
            operator_id="b1.cross_rmw_roundtrip_param_event",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="ParameterEvent",
            description="Positive cross-RMW round-trip of deeply nested ParameterEvent (Fast DDS <-> Cyclone DDS).",
            capabilities=("S5.B1.cross_rmw_roundtrip", "S5.B2.nested_struct_seq"),
            expect_invalid=False,
            mode="cross_rmw_roundtrip",
            pub_variant="normal",
        ),
        S5Operator(
            operator_id="b1.cross_rmw_roundtrip_field_type",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="FieldType",
            description="Positive cross-RMW round-trip of 8B-aligned max-255B FieldType (Fast DDS <-> Cyclone DDS).",
            capabilities=("S5.B1.cross_rmw_roundtrip", "S5.B1.alignment_padding"),
            expect_invalid=False,
            mode="cross_rmw_roundtrip",
            pub_variant="max_bound",
        ),
        # ==================== S5.B2: Size / Bounds / Bounded String & Seq / Nesting ====================
        S5Operator(
            operator_id="b2.str_len_zero",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with declared length 0 (violates mandatory NUL terminator).",
            capabilities=("S5.B2.str_len_edge",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_one_no_nul",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with declared length 1 and non-NUL byte 'A'.",
            capabilities=("S5.B2.str_len_edge",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_256_truncated",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length 256 with only 16 trailing bytes.",
            capabilities=("S5.B2.str_len_overflow",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_plus_one_truncated",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length len+1 beyond remaining packet buffer.",
            capabilities=("S5.B2.str_len_edge",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_int32_max",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length 0x7FFFFFFF with 8-byte body.",
            capabilities=("S5.B2.str_len_overflow",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_uint32_max",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length 0xFFFFFFFF (len+1 integer wraparound).",
            capabilities=("S5.B2.str_len_overflow",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.seq_len_uint32_max",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="UInt8MultiArray",
            description="UInt8MultiArray declaring data sequence length 0xFFFFFFFF with 4 bytes.",
            capabilities=("S5.B2.seq_len_overflow",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.payload_truncated_encap_only",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA submessage truncated to 2 bytes inside encapsulation header.",
            capabilities=("S5.B2.payload_truncation",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.bounded_str_node_info_over_256",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="NodeEntitiesInfo",
            description="NodeEntitiesInfo carrying 300-byte node_namespace exceeding string<=256 IDL bound.",
            capabilities=("S5.B2.bounded_string",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.bounded_str_fieldtype_over_255",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="FieldType",
            description="FieldType carrying 280-byte nested_type_name exceeding string<=255 IDL bound.",
            capabilities=("S5.B2.bounded_string", "S5.B1.alignment_padding"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.bounded_str_fieldtype_huge_len",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="FieldType",
            description="FieldType declaring nested_type_name length 0x7FFFFFFF with 8-byte tail.",
            capabilities=("S5.B2.bounded_string", "S5.B2.str_len_overflow"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.bounded_seq_solid_prim_over_3",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="SolidPrimitive",
            description="SolidPrimitive carrying 8 float64 dimensions exceeding float64[<=3] IDL bound.",
            capabilities=("S5.B2.bounded_sequence",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.bounded_seq_solid_prim_mul_wrap",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="SolidPrimitive",
            description="SolidPrimitive declaring dimensions count 0x20000001 (count*8=8 wraparound in 32-bit).",
            capabilities=("S5.B2.bounded_sequence", "S5.B2.seq_len_overflow"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.bounded_nested_param_desc_over_1",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="ParameterDescriptor",
            description="ParameterDescriptor carrying 3 FloatingPointRange structs exceeding <=1 IDL bound.",
            capabilities=("S5.B2.bounded_sequence", "S5.B2.nested_struct_seq"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.nested_diag_kv_seq_overflow",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="DiagnosticArray",
            description="DiagnosticArray with valid outer Header/status but inner KeyValue[] count=0x7FFFFFFF.",
            capabilities=("S5.B2.nested_struct_seq", "S5.B2.seq_len_overflow"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.nested_param_event_trunc_mid",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="ParameterEvent",
            description="Authentic ParameterEvent CDR truncated mid-way inside nested ParameterValue sequences.",
            capabilities=("S5.B2.nested_struct_seq", "S5.B2.payload_truncation"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.dheader_zero_empty",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="D_CDR2_LE with DHEADER=0 followed by trailing CDR string bytes.",
            capabilities=("S5.B2.dheader_emheader_bounds", "S5.B1.encap_dcdr2_plcdr2"),
            expect_invalid=True,
        ),
        # ==================== S5.B3: Primitive Normalization ====================
        S5Operator(
            operator_id="b3.bool_non_canonical_255",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="Bool",
            description="CDR Bool carrying non-canonical byte 0xFF instead of 0x00/0x01.",
            capabilities=("S5.B3.bool_non_canonical",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.bool_non_canonical_2",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="Bool",
            description="CDR Bool carrying non-canonical byte 0x02 instead of 0x00/0x01.",
            capabilities=("S5.B3.bool_non_canonical",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.str_missing_nul_terminator",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with exact declared length 12 but missing trailing NUL byte.",
            capabilities=("S5.B3.string_nul",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.str_embedded_nul",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with embedded NUL byte inside declared length 12.",
            capabilities=("S5.B3.string_nul",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.float64_nan",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="Float64",
            description="CDR Float64 carrying IEEE-754 signaling NaN payload.",
            capabilities=("S5.B3.float_special",),
            expect_invalid=False,
        ),
        S5Operator(
            operator_id="b3.nested_bool_non_canonical",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="ParameterDescriptor",
            description="ParameterDescriptor with non-canonical read_only=0x7F and dynamic_typing=0xFE.",
            capabilities=("S5.B3.bool_non_canonical", "S5.B2.nested_struct_seq"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.float64_inf_snan_bounded",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="SolidPrimitive",
            description="SolidPrimitive carrying [+Inf, -Inf, sNaN] in bounded float64[<=3].",
            capabilities=("S5.B3.float_special", "S5.B2.bounded_sequence"),
            expect_invalid=False,
        ),
        S5Operator(
            operator_id="b3.wstring_odd_len_surrogate",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="KeyedWString",
            description="KeyedWString with odd-byte UTF-16 wstring length and lone high surrogate 0xD800.",
            capabilities=("S5.B3.wstring_encoding",),
            expect_invalid=True,
            requires_client_idl=True,
        ),
        # ==================== S5.B4: Key-Only CDR & Inline QoS ====================
        S5Operator(
            operator_id="b4.key_only_truncated",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="RTPS DATA with KEY_PRESENT (K=1, D=0) and truncated 2-byte payload.",
            capabilities=("S5.B4.key_flag_malformed",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b4.data_and_key_both_set",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Illegal RTPS DATA with both D and K flags set (0x0D) and truncated payload.",
            capabilities=("S5.B4.key_flag_malformed",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b4.inline_qos_key_hash_dispose",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="RTPS DATA with Q=1 inline QoS PID_KEY_HASH + PID_STATUS_INFO(DISPOSED|UNREGISTERED) + K=1.",
            capabilities=("S5.B4.inline_qos_key_hash",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b4.inline_qos_octets_oob",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="RTPS DATA with Q=1, octetsToInlineQos=0xFFF0 and un-terminated PID_KEY_HASH len=0xFFFF.",
            capabilities=("S5.B4.inline_qos_key_hash",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b4.keyed_topic_k_only_dispose",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="KeyedWString",
            description="KeyedWString topic receiving K-only truncated key CDR with PID_KEY_HASH mismatch.",
            capabilities=("S5.B4.keyed_topic_cdr", "S5.B4.inline_qos_key_hash"),
            expect_invalid=True,
            requires_client_idl=True,
        ),
        # ==================== S5.B5: DATA_FRAG State Machine & Pool Exhaustion ====================
        S5Operator(
            operator_id="b5.frag_sample_size_huge",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG declaring sampleSize=0x7FFFFFFF with 16-byte fragment.",
            capabilities=("S5.B5.frag_bounds_overflow",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_size_zero",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG declaring fragmentSize=0 (division-by-zero / loop guard).",
            capabilities=("S5.B5.frag_size_zero",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_out_of_order_dup_missing_tail",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Out-of-order + duplicate DATA_FRAG with missing final fragment followed by health probes.",
            capabilities=("S5.B5.frag_reorder_dup_gap",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_starting_num_overflow",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG with fragmentStartingNum=0xFFFFFFFF and fragmentsInSubmessage=0xFFFF.",
            capabilities=("S5.B5.frag_bounds_overflow",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_valid_reassembly_control",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Valid 2-fragment DATA_FRAG String to verify reassembly path works.",
            capabilities=("S5.B5.frag_valid_control",),
            expect_invalid=False,
        ),
        S5Operator(
            operator_id="b5.frag_conflicting_sample_size",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Same writerSN DATA_FRAG with conflicting sampleSize (frag1=64B vs frag2=65536B).",
            capabilities=("S5.B5.frag_conflict_overlap",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_overlapping_huge_count",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG declaring fragmentsInSubmessage=10 (320B) while carrying only 16 bytes.",
            capabilities=("S5.B5.frag_conflict_overlap", "S5.B5.frag_bounds_overflow"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_data_and_frag_same_sn",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Interleave incomplete DATA_FRAG, full DATA, and second DATA_FRAG on the same writerSN.",
            capabilities=("S5.B5.frag_conflict_overlap",),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_key_flag_inline_qos",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG with K=1 and Q=1 carrying malformed PID_KEY_HASH without sentinel.",
            capabilities=("S5.B5.frag_conflict_overlap", "S5.B4.inline_qos_key_hash"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_complex_bounded_over_256",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="NodeEntitiesInfo",
            description="Multi-fragment DATA_FRAG reassembling a 300-byte NodeEntitiesInfo violating string<=256.",
            capabilities=("S5.B5.frag_reorder_dup_gap", "S5.B2.bounded_string"),
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_pool_exhaustion_burst",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Persistent-subscriber burst of 80 distinct writerSN incomplete 1MB DATA_FRAG allocations.",
            capabilities=("S5.B5.frag_pool_exhaustion",),
            expect_invalid=True,
            mode="burst_stateful",
        ),
    )
}


def available_s5_operators(*, include_client_idl: bool | None = None) -> list[str]:
    """Return sorted operator IDs available under the current host overlay."""
    allow_idl = has_client_idl_overlay() if include_client_idl is None else bool(include_client_idl)
    return sorted(
        op_id
        for op_id, op in S5_OPERATORS.items()
        if (not op.requires_client_idl) or allow_idl
    )


def get_s5_operator(operator_id: str) -> S5Operator:
    if operator_id not in S5_OPERATORS:
        raise KeyError(f"unknown S5 operator: {operator_id}")
    return S5_OPERATORS[operator_id]


def _build_node_entities_info_cdr(ns_bytes: bytes, name_bytes: bytes) -> bytes:
    buf = _pad4(_cdr_string(ns_bytes))
    buf = _pad4(buf + _cdr_string(name_bytes))
    buf += struct.pack("<II", 0, 0)  # empty reader_gid_seq, writer_gid_seq
    return buf


def _build_field_type_cdr(
    type_id: int,
    capacity: int,
    string_capacity: int,
    nested_name: bytes,
    *,
    misalign_8b: bool = False,
) -> bytes:
    buf = struct.pack("<B", type_id & 0xFF)
    buf += b"\x00" * (3 if misalign_8b else 7)  # proper 8B alignment vs corrupted 4B alignment
    buf += struct.pack("<QQ", capacity & 0xFFFFFFFFFFFFFFFF, string_capacity & 0xFFFFFFFFFFFFFFFF)
    buf += _cdr_string(nested_name)
    return buf


def _build_solid_primitive_cdr(
    prim_type: int,
    dims: list[float],
    *,
    declared_dim_count: int | None = None,
) -> bytes:
    buf = struct.pack("<B", prim_type & 0xFF)
    buf = _pad4(buf)
    count = len(dims) if declared_dim_count is None else declared_dim_count
    buf += struct.pack("<I", count & 0xFFFFFFFF)
    buf = _pad8(buf)
    for d in dims:
        buf += struct.pack("<d", d)
    buf += struct.pack("<I", 0)  # empty polygon.points
    return buf


def _build_param_descriptor_cdr(
    name: bytes,
    *,
    read_only_byte: int = 0,
    dynamic_typing_byte: int = 0,
    fp_ranges: int = 1,
    int_ranges: int = 0,
) -> bytes:
    buf = _pad4(_cdr_string(name))
    buf += struct.pack("<B", 4)  # type=STRING
    buf = _pad4(buf)
    buf = _pad4(buf + _cdr_string(b"desc_mut"))
    buf = _pad4(buf + _cdr_string(b"c0"))
    buf += struct.pack("<BB", read_only_byte & 0xFF, dynamic_typing_byte & 0xFF)
    buf = _pad4(buf)
    buf += struct.pack("<I", fp_ranges & 0xFFFFFFFF)
    if fp_ranges > 0:
        buf = _pad8(buf)
        for i in range(fp_ranges):
            buf += struct.pack("<ddd", -1.0 - i, 1.0 + i, 0.5)
    buf = _pad4(buf)
    buf += struct.pack("<I", int_ranges & 0xFFFFFFFF)
    if int_ranges > 0:
        buf = _pad8(buf)
        for _ in range(int_ranges):
            buf += struct.pack("<qqQ", -10, 10, 1)
    return buf


def _build_diag_array_inner_overflow_cdr() -> bytes:
    # std_msgs/Header: Time(int32 sec, uint32 nanosec) + string frame_id
    buf = struct.pack("<iI", 1700000001, 0)
    buf = _pad4(buf + _cdr_string(b"diag_mut"))
    # status sequence: 1 DiagnosticStatus
    buf += struct.pack("<I", 1)
    buf += struct.pack("<B", 0)  # level
    buf = _pad4(buf)
    buf = _pad4(buf + _cdr_string(b"st0"))
    buf = _pad4(buf + _cdr_string(b"msg0"))
    buf = _pad4(buf + _cdr_string(b"hw0"))
    # inner values KeyValue[] declares 0x7FFFFFFF entries with 4 trailing bytes
    buf += struct.pack("<I", 0x7FFFFFFF) + b"\x04\x00\x00\x00"
    return buf


def _materialize_composed_spec(
    template: RtpsDataTemplate,
    mutation_spec: Mapping[str, Any],
    seq: int,
) -> list[dict[str, Any]]:
    """Materialize a Depth-2+ 3-layer composed mutation applied directly to captured template CDR."""
    l2 = dict(mutation_spec.get("layer2") or {})
    l3 = dict(mutation_spec.get("layer3") or {})

    # Layer 3: mutate authentic captured CDR payload bytes
    encap_hex = l3.get("encap_hex")
    encap_kind = bytes.fromhex(encap_hex) if encap_hex else (template.encapsulation_kind or ENCAP_CDR_LE)
    encap_opts = bytes.fromhex(l3["encap_opts_hex"]) if l3.get("encap_opts_hex") else (template.encapsulation_options or b"\x00\x00")
    payload = bytearray(template.cdr_payload)

    transform = str(l3.get("transform", "tamper_u32"))
    if transform == "tamper_u32" and len(payload) >= 4:
        offset_mode = str(l3.get("offset_mode", "first_u32"))
        val = int(l3.get("u32_value", 0x7FFFFFFF)) & 0xFFFFFFFF
        if offset_mode == "exact" and l3.get("byte_offset") is not None:
            off = min(max(0, int(l3["byte_offset"])), len(payload) - 4)
        elif offset_mode == "mid_u32" and len(payload) >= 12:
            off = (len(payload) // 8) * 4
        elif offset_mode == "tail_u32" and len(payload) >= 8:
            off = ((len(payload) - 4) // 4) * 4
        else:
            off = 0
        payload[off : off + 4] = struct.pack("<I", val)
    elif transform == "truncate":
        keep = max(1, min(len(payload), int(l3.get("keep_bytes", max(1, len(payload) // 2)))))
        payload = payload[:keep]
    elif transform == "prepend_dheader":
        dh = int(l3.get("dheader", 0x7FFFFFFF)) & 0xFFFFFFFF
        payload = bytearray(struct.pack("<I", dh) + bytes(payload))
    elif transform == "flip_bytes" and len(payload) > 0:
        positions = list(l3.get("positions") or [0])
        xor_mask = int(l3.get("xor_mask", 0xFF)) & 0xFF
        for pos in positions:
            idx = int(pos) % len(payload)
            payload[idx] ^= xor_mask
    elif transform == "append_garbage":
        extra_len = int(l3.get("extra_len", 64))
        payload.extend(b"\xfe" * max(1, min(extra_len, 4096)))

    serialized = encap_kind + encap_opts + bytes(payload)

    # Layer 2: RTPS framing & fragmentation composition
    submsg_mode = str(l2.get("submsg_mode", "data"))
    iqos = b""
    extra_flag = 0
    if l2.get("add_inline_qos"):
        extra_flag |= FLAG_INLINE_QOS
        iqos = build_inline_qos(
            [(PID_KEY_HASH, b"\xab" * 16), (PID_STATUS_INFO, b"\x00\x00\x00\x03")],
            include_sentinel=bool(l2.get("iqos_sentinel", True)),
        )

    if submsg_mode == "data":
        flags = int(l2.get("data_flags", FLAG_ENDIAN_LE | FLAG_DATA_PRESENT)) | extra_flag
        pkt = build_rtps_data_packet(
            template,
            seq_num=seq,
            data_flags=flags,
            inline_qos=iqos,
            octets_to_inline_qos=l2.get("octets_to_iqos"),
            raw_serialized_payload=serialized,
            pad_to_4=bool(l2.get("pad_to_4", True)),
        )
        return [{"bytes": pkt, "submessage_kind": "DATA", "seq_num": seq, "delay_ms": 0.0}]

    if submsg_mode == "data_frag_ooo_gap":
        frag_size = max(16, int(l2.get("frag_size", 24)))
        frags = [serialized[i : i + frag_size] for i in range(0, len(serialized), frag_size)]
        if len(frags) < 2:
            frags = [serialized[:16], serialized[16:] or b"\x41" * 16]
        # Send out of order, duplicate frag 2, omit last fragment if >= 3 or claim larger sample_size
        claimed_sample_size = int(l2.get("sample_size_override", len(serialized) + frag_size))
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frags[1], frags[0]],
            sample_size=claimed_sample_size,
            fragment_size=frag_size,
            starting_nums=[2, 1],
            data_frag_flags=(FLAG_ENDIAN_LE | extra_flag),
            inline_qos=iqos,
        )
        return [{"bytes": p, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0} for p in pkts]

    if submsg_mode == "data_frag_conflict":
        frag_size = max(16, int(l2.get("frag_size", 24)))
        f1 = serialized[:frag_size]
        f2 = serialized[frag_size : frag_size * 2] or (b"B" * frag_size)
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[f1, f2],
            sample_size=len(serialized),
            sample_sizes=[max(32, len(serialized)), int(l2.get("conflict_sample_size", 131072))],
            fragment_size=frag_size,
            starting_nums=[1, 2],
            data_frag_flags=(FLAG_ENDIAN_LE | extra_flag),
            inline_qos=iqos,
        )
        return [{"bytes": p, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0} for p in pkts]

    if submsg_mode == "data_frag_burst":
        count = max(10, min(120, int(l2.get("burst_count", 40))))
        frag_size = int(l2.get("frag_size", 512))
        sample_size = int(l2.get("sample_size_override", 524288))
        chunk = (serialized + (b"Z" * 32))[:32]
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[chunk] * count,
            seq_nums=[seq + i for i in range(count)],
            sample_size=sample_size,
            fragment_size=frag_size,
            starting_nums=[1] * count,
            data_frag_flags=(FLAG_ENDIAN_LE | extra_flag),
            inline_qos=iqos,
        )
        return [
            {"bytes": p, "submessage_kind": "DATA_FRAG", "seq_num": seq + i, "delay_ms": 2.0}
            for i, p in enumerate(pkts)
        ]

    # Fallback: valid multi-fragment split of mutated serialized payload
    frag_size = max(16, int(l2.get("frag_size", 24)))
    frags = [serialized[i : i + frag_size] for i in range(0, len(serialized), frag_size)]
    pkts = build_rtps_data_frag_packets(
        template,
        seq_num=seq,
        fragments=frags,
        sample_size=len(serialized),
        fragment_size=frag_size,
        starting_nums=list(range(1, len(frags) + 1)),
        data_frag_flags=(FLAG_ENDIAN_LE | extra_flag),
        inline_qos=iqos,
    )
    return [{"bytes": p, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 8.0} for p in pkts]


S5_BFS_PRIMITIVES: tuple[tuple[str, str], ...] = (
    ("l2:data_frag_split", "S5.B5"),
    ("l2:data_frag_ooo_gap", "S5.B5"),
    ("l2:data_frag_conflict", "S5.B5"),
    ("l2:data_frag_burst", "S5.B5"),
    ("l2:inline_qos", "S5.B4"),
    ("l3:tamper_u32", "S5.B2"),
    ("l3:truncate", "S5.B2"),
    ("l3:prepend_dheader", "S5.B1"),
    ("l3:flip_bytes", "S5.B2"),
    ("l3:append_garbage", "S5.B2"),
    ("encap:0000", "S5.B1"),
    ("encap:0007", "S5.B1"),
    ("encap:0009", "S5.B1"),
    ("encap:000b", "S5.B1"),
)


def generate_evolved_case(
    rng: random.Random,
    *,
    evolution_index: int,
    rmws: list[str],
    seed: int = 0,
    msg_type_override: str | None = None,
    rmw_override: str | None = None,
    bfs_ops: Sequence[str] | None = None,
    depth_override: int | None = None,
) -> dict[str, Any]:
    """Deterministically synthesize a Depth-2/3 3-layer composed S5 fuzz case (non-overlapping SN)."""
    complex_msgs = (
        "ParameterEvent",
        "DiagnosticArray",
        "ParameterDescriptor",
        "SolidPrimitive",
        "NodeEntitiesInfo",
        "FieldType",
        "UInt8MultiArray",
        "String",
    )
    msg_type = msg_type_override if msg_type_override is not None else complex_msgs[evolution_index % len(complex_msgs)]
    rmw = rmw_override if rmw_override is not None else rmws[evolution_index % len(rmws)]
    reliability = "reliable" if msg_type_override is None else "reliable"

    if bfs_ops:
        submsg_mode = "data"
        transform = "identity"
        encap_choice: str | None = None
        add_iqos = False
        for tok in bfs_ops:
            t = str(tok)
            if t == "l2:inline_qos":
                add_iqos = True
            elif t.startswith("l2:"):
                submsg_mode = t.split(":", 1)[1]
            elif t.startswith("l3:"):
                transform = t.split(":", 1)[1]
            elif t.startswith("encap:"):
                encap_choice = t.split(":", 1)[1]
        if transform == "identity" and encap_choice is None and submsg_mode == "data":
            transform = "tamper_u32"
        depth_val = int(depth_override or len(bfs_ops))
    else:
        submsg_mode = rng.choice([
            "data",
            "data_frag_split",
            "data_frag_ooo_gap",
            "data_frag_conflict",
            "data_frag_burst",
        ])
        transform = rng.choice([
            "tamper_u32",
            "truncate",
            "prepend_dheader",
            "flip_bytes",
            "append_garbage",
        ])
        encap_choice = rng.choice([
            None,
            ENCAP_CDR_BE.hex(),
            ENCAP_CDR2_LE.hex(),
            ENCAP_D_CDR2_LE.hex(),
            ENCAP_PL_CDR2_LE.hex(),
        ])
        add_iqos = rng.random() < 0.35
        depth_val = 2

    l2: dict[str, Any] = {
        "submsg_mode": submsg_mode,
        "add_inline_qos": add_iqos,
        "iqos_sentinel": rng.random() < 0.7,
        "frag_size": rng.choice([16, 24, 32, 64]),
    }
    if submsg_mode == "data_frag_burst":
        l2["burst_count"] = rng.choice([30, 50])
        l2["sample_size_override"] = rng.choice([262144, 1048576])
    elif submsg_mode == "data_frag_conflict":
        l2["conflict_sample_size"] = rng.choice([65536, 0x7FFFFFFF])
    elif submsg_mode == "data" and rng.random() < 0.25:
        l2["data_flags"] = rng.choice([
            FLAG_ENDIAN_LE | FLAG_KEY_PRESENT,
            FLAG_ENDIAN_LE | FLAG_DATA_PRESENT | FLAG_KEY_PRESENT,
        ])

    l3: dict[str, Any] = {"transform": transform}
    if encap_choice is not None:
        l3["encap_hex"] = encap_choice
    if transform == "tamper_u32":
        l3["offset_mode"] = rng.choice(["first_u32", "mid_u32", "tail_u32", "exact"])
        if l3["offset_mode"] == "exact":
            l3["byte_offset"] = rng.choice([0, 4, 8, 12, 16, 20, 24, 32, 48])
        l3["u32_value"] = rng.choice([0, 257, 300, 0x10000, 0x20000001, 0x7FFFFFFF, 0xFFFFFFFF])
    elif transform == "truncate":
        l3["keep_bytes"] = rng.choice([2, 6, 12, 24])
    elif transform == "prepend_dheader":
        l3["dheader"] = rng.choice([0, 4, 0x7FFFFFFF, 0xFFFFFFFF])
        l3["encap_hex"] = ENCAP_D_CDR2_LE.hex()
    elif transform == "flip_bytes":
        l3["positions"] = [rng.randint(0, 48) for _ in range(rng.randint(1, 3))]
        l3["xor_mask"] = rng.choice([0x01, 0x80, 0xFF])
    elif transform == "append_garbage":
        l3["extra_len"] = rng.choice([13, 64, 256])

    mode = "burst_stateful" if submsg_mode == "data_frag_burst" else "single_shot"
    op_chain = f"evo.{msg_type.lower()}+{submsg_mode}+{transform}"
    if encap_choice:
        op_chain += f"+encap_{encap_choice}"

    caps: list[str] = ["S5.B2.nested_struct_seq"]
    if submsg_mode != "data":
        caps.append("S5.B5.frag_conflict_overlap")
    if submsg_mode == "data_frag_burst":
        caps.append("S5.B5.frag_pool_exhaustion")
    if encap_choice in (ENCAP_D_CDR2_LE.hex(), ENCAP_PL_CDR2_LE.hex()):
        caps.append("S5.B1.encap_dcdr2_plcdr2")
    if add_iqos:
        caps.append("S5.B4.inline_qos_key_hash")

    # Only mark expect_invalid=True when the composed spec applies a provably malformed wire,
    # encapsulation, fragmentation, inline-QoS, or key-flag violation. Pure byte/u32 edits on
    # plain CDR_LE DATA or valid data_frag_split may validly alter string/numeric values
    # (e.g. 'SEED' -> 'SDED') without violating CDR syntax; real crashes, corruption, bound
    # violations, DoS, and RSS spikes are still caught unconditionally by S5Oracle Rules 1-4.
    data_flags_val = int(l2.get("data_flags", FLAG_ENDIAN_LE | FLAG_DATA_PRESENT))
    expect_invalid = bool(
        encap_choice is not None
        or submsg_mode in ("data_frag_ooo_gap", "data_frag_conflict", "data_frag_burst")
        or transform in ("truncate", "prepend_dheader")
        or (add_iqos and not bool(l2.get("iqos_sentinel", True)))
        or bool(data_flags_val & FLAG_KEY_PRESENT)
    )

    family = "S5.B5" if submsg_mode != "data" else ("S5.B1" if encap_choice else "S5.B2")
    return {
        "depth": depth_val,
        "operator_id": "composed.depth2",
        "operator_chain": op_chain,
        "family": family,
        "capabilities": caps,
        "target_id": WIRE_CDR_BOUNDS_TARGET if family != "S5.B1" else WIRE_CDR_INTEROP_TARGET,
        "msg_type": msg_type,
        "expect_invalid": expect_invalid,
        "rmw": rmw,
        "reliability": reliability,
        "mode": mode,
        "seed": seed,
        "mutation_spec": {
            "operator_id": "composed.depth2",
            "seq_offset": 1,
            "layer2": l2,
            "layer3": l3,
        },
    }


def materialize_wire_packets(
    template: RtpsDataTemplate,
    mutation_spec: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Build concrete RTPS UDP packet(s) from a captured template and S5 mutation spec."""
    op = str(mutation_spec["operator_id"])
    seq = template.writer_seq_num + int(mutation_spec.get("seq_offset", 1))

    if op == "composed.depth2":
        return _materialize_composed_spec(template, mutation_spec, seq)

    def _one(pkt: bytes, kind: str = "DATA", s: int = seq, delay_ms: float = 0.0) -> list[dict[str, Any]]:
        return [{"bytes": pkt, "submessage_kind": kind, "seq_num": s, "delay_ms": delay_ms}]

    # ==================== S5.B1 ====================
    if op == "b1.encap_cdr_be_mismatch":
        cdr = struct.pack("<I", 12) + b"S5_BE_MISM!\x00"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_BE, cdr_payload=cdr))

    if op == "b1.encap_cdr_be_valid":
        text = b"S5_CDR_BE_OK\x00"
        cdr = struct.pack(">I", len(text)) + text
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_BE, cdr_payload=cdr))

    if op == "b1.encap_xcdr2_mismatch":
        text = b"S5_XCDR2_MIS\x00"
        cdr = struct.pack("<I", len(text)) + text
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR2_LE, cdr_payload=cdr))

    if op == "b1.encap_unknown_kind":
        text = b"S5_UNK_ENCAP\x00"
        cdr = struct.pack("<I", len(text)) + text
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=b"\xff\xfe", cdr_payload=cdr))

    if op == "b1.padding_misaligned_options":
        cdr = b"\x05\x00\x00"
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                encapsulation_kind=ENCAP_CDR_LE,
                encapsulation_options=b"\x00\x03",
                cdr_payload=cdr,
                pad_to_4=False,
            )
        )

    if op == "b1.encap_dcdr2_dheader_overflow":
        # D_CDR2_LE: 4-byte DHEADER=0x7FFFFFFF followed by truncated FieldType bytes
        cdr = struct.pack("<I", 0x7FFFFFFF) + b"\x11\x00\x00\x00\x01\x00\x00\x00"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_D_CDR2_LE, cdr_payload=cdr))

    if op == "b1.encap_plcdr2_emheader_bad":
        # PL_CDR2_LE: DHEADER=16, EMHEADER with M=1 (bit31), LC=4 (bits28..30 -> 0x40000000), member_id=0x0FFFFFFE
        emheader = 0x80000000 | (4 << 28) | 0x0FFFFFFE
        cdr = struct.pack("<III", 16, emheader, 0x7FFFFFFF) + b"PLCDR2!!"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_PL_CDR2_LE, cdr_payload=cdr))

    if op == "b1.fieldtype_8b_align_corrupt":
        cdr = _build_field_type_cdr(17, 100, 255, b"MISALIGNED", misalign_8b=True)[:-6]
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr, pad_to_4=False))

    if op == "b1.encap_xcdr2_uint8array":
        cdr = bytes(template.cdr_payload) + (b"\xfe" * 32)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR2_LE, cdr_payload=cdr))

    if op == "b1.encap_dcdr2_fieldtype_corrupt":
        buf = bytearray(template.cdr_payload or _build_field_type_cdr(17, 100, 255, b"DCDR2_FT"))
        if buf:
            buf[0] ^= 0xFF
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_D_CDR2_LE, cdr_payload=bytes(buf)))

    if op in (
        "b1.cross_rmw_roundtrip_node_info",
        "b1.cross_rmw_roundtrip_param_event",
        "b1.cross_rmw_roundtrip_field_type",
    ):
        # Cross-RMW round-trip runs publisher->subscriber natively; return template passthrough if invoked offline.
        return _one(build_rtps_data_packet(template, seq_num=seq))

    # ==================== S5.B2 ====================
    if op == "b2.str_len_zero":
        cdr = struct.pack("<I", 0)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.str_len_one_no_nul":
        cdr = struct.pack("<I", 1) + b"A"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr, pad_to_4=False))

    if op == "b2.str_len_256_truncated":
        cdr = struct.pack("<I", 256) + b"A" * 16
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.str_len_plus_one_truncated":
        body = b"SHORT_STR_12"
        cdr = struct.pack("<I", len(body) + 1) + body
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr, pad_to_4=False))

    if op == "b2.str_len_int32_max":
        cdr = struct.pack("<I", 0x7FFFFFFF) + b"OVERFLOW"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.str_len_uint32_max":
        cdr = struct.pack("<I", 0xFFFFFFFF) + b"WRAPARND"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.seq_len_uint32_max":
        cdr = struct.pack("<III", 0, 0, 0xFFFFFFFF) + b"\x41\x42\x43\x44"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.payload_truncated_encap_only":
        return _one(build_rtps_data_packet(template, seq_num=seq, raw_serialized_payload=b"\x00\x01", pad_to_4=False))

    if op == "b2.bounded_str_node_info_over_256":
        over_ns = b"/" + (b"X" * 299)  # 300 chars > string<=256 bound
        cdr = _build_node_entities_info_cdr(over_ns, b"ok_node")
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.bounded_str_fieldtype_over_255":
        over_name = b"F" * 280  # 280 chars > string<=255 bound
        cdr = _build_field_type_cdr(17, 64, 255, over_name)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.bounded_str_fieldtype_huge_len":
        buf = struct.pack("<B", 17) + (b"\x00" * 7) + struct.pack("<QQI", 64, 255, 0x7FFFFFFF) + b"HUGEFT!!"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=buf))

    if op == "b2.bounded_seq_solid_prim_over_3":
        cdr = _build_solid_primitive_cdr(1, [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0])
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.bounded_seq_solid_prim_mul_wrap":
        # 0x20000001 * 8 == 8 (mod 2^32)
        cdr = _build_solid_primitive_cdr(1, [1.5], declared_dim_count=0x20000001)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.bounded_nested_param_desc_over_1":
        cdr = _build_param_descriptor_cdr(b"OVER_BOUND_FP", fp_ranges=3, int_ranges=0)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.nested_diag_kv_seq_overflow":
        cdr = _build_diag_array_inner_overflow_cdr()
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.nested_param_event_trunc_mid":
        # Take authentic ParameterEvent CDR from captured seed and truncate at 60%
        src = template.cdr_payload
        trunc = src[: max(12, (len(src) * 3) // 5)] if len(src) > 12 else b"\x01\x00\x00\x00\x02\x00\x00\x00"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=trunc, pad_to_4=False))

    if op == "b2.dheader_zero_empty":
        cdr = struct.pack("<I", 0) + _cdr_string(b"AFTER_ZERO_DH")
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_D_CDR2_LE, cdr_payload=cdr))

    # ==================== S5.B3 ====================
    if op == "b3.bool_non_canonical_255":
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=b"\xff", pad_to_4=False))

    if op == "b3.bool_non_canonical_2":
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=b"\x02", pad_to_4=False))

    if op == "b3.str_missing_nul_terminator":
        raw_str = b"NO_NUL_HEREX"
        cdr = struct.pack("<I", len(raw_str)) + raw_str
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b3.str_embedded_nul":
        raw_str = b"ABC\x00DEFGH\x00\x00\x00"
        cdr = struct.pack("<I", len(raw_str)) + raw_str
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b3.float64_nan":
        cdr = struct.pack("<Q", 0x7FF8000000000001)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b3.nested_bool_non_canonical":
        cdr = _build_param_descriptor_cdr(b"BAD_BOOL_DESC", read_only_byte=0x7F, dynamic_typing_byte=0xFE, fp_ranges=0)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b3.float64_inf_snan_bounded":
        buf = struct.pack("<B", 1) + (b"\x00" * 3) + struct.pack("<I", 3)
        buf = _pad8(buf)
        buf += struct.pack("<QQQ", 0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000001)
        buf += struct.pack("<I", 0)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=buf))

    if op == "b3.wstring_odd_len_surrogate":
        # KeyedWString: uint32 id + string<64> key_tag + wstring (odd byte len 5 + lone surrogate 0xD800) + seq<octet>
        buf = struct.pack("<I", 7)
        buf = _pad4(buf + _cdr_string(b"k_ws"))
        buf += struct.pack("<I", 5) + b"\x00\xd8\x41\x00\x42"
        buf = _pad4(buf) + struct.pack("<I", 0)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=buf))

    # ==================== S5.B4 ====================
    if op == "b4.key_only_truncated":
        flags = FLAG_ENDIAN_LE | FLAG_KEY_PRESENT
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                data_flags=flags,
                raw_serialized_payload=b"\x00\x01\x00\x00\xde\xad",
                pad_to_4=False,
            )
        )

    if op == "b4.data_and_key_both_set":
        flags = FLAG_ENDIAN_LE | FLAG_DATA_PRESENT | FLAG_KEY_PRESENT
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                data_flags=flags,
                raw_serialized_payload=b"\x00\x01\x00\x00\x04\x00",
                pad_to_4=False,
            )
        )

    if op == "b4.inline_qos_key_hash_dispose":
        flags = FLAG_ENDIAN_LE | FLAG_INLINE_QOS | FLAG_KEY_PRESENT
        iqos = build_inline_qos([
            (PID_KEY_HASH, b"\xde\xad\xbe\xef" * 4),
            (PID_STATUS_INFO, b"\x00\x00\x00\x03"),  # DISPOSED | UNREGISTERED
        ])
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                data_flags=flags,
                inline_qos=iqos,
                cdr_payload=_cdr_string(b"KEY_DISPOSE_TEST"),
            )
        )

    if op == "b4.inline_qos_octets_oob":
        flags = FLAG_ENDIAN_LE | FLAG_INLINE_QOS | FLAG_DATA_PRESENT
        iqos = build_inline_qos(
            [(PID_KEY_HASH, b"\xaa" * 8)],
            include_sentinel=False,
            declared_len_override=0xFFFF,
        )
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                data_flags=flags,
                octets_to_inline_qos=0xFFF0,
                inline_qos=iqos,
                cdr_payload=_cdr_string(b"IQOS_OOB"),
                pad_to_4=False,
            )
        )

    if op == "b4.keyed_topic_k_only_dispose":
        flags = FLAG_ENDIAN_LE | FLAG_INLINE_QOS | FLAG_KEY_PRESENT
        iqos = build_inline_qos([(PID_KEY_HASH, b"\x11" * 16), (PID_STATUS_INFO, b"\x00\x00\x00\x01")])
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                data_flags=flags,
                inline_qos=iqos,
                raw_serialized_payload=b"\x00\x01\x00\x00\x01\x00",
                pad_to_4=False,
            )
        )

    # ==================== S5.B5 ====================
    if op == "b5.frag_sample_size_huge":
        frag0 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 0x7FFFFFF0) + b"HUGEFRAG"
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag0],
            sample_size=0x7FFFFFFF,
            fragment_size=64,
            starting_nums=[1],
        )
        return [{"bytes": pkts[0], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 0.0}]

    if op == "b5.frag_size_zero":
        frag0 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 12) + b"ZEROFRAG\x00\x00\x00\x00"
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag0],
            sample_size=64,
            fragment_size=0,
            starting_nums=[1],
        )
        return [{"bytes": pkts[0], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 0.0}]

    if op == "b5.frag_out_of_order_dup_missing_tail":
        frag1 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 88) + b"A" * 24
        frag2 = b"B" * 32
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag2, frag2, frag1],
            sample_size=96,
            fragment_size=32,
            starting_nums=[2, 2, 1],
        )
        return [{"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 15.0} for pkt in pkts]

    if op == "b5.frag_starting_num_overflow":
        frag0 = ENCAP_CDR_LE + b"\x00\x00" + b"X" * 16
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag0],
            sample_size=128,
            fragment_size=64,
            starting_nums=[0xFFFFFFFF],
            fragments_in_submessage=[0xFFFF],
        )
        return [{"bytes": pkts[0], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 0.0}]

    if op == "b5.frag_valid_reassembly_control":
        text = b"S5_FRAG_REASSEMBLED_OK_0123456789\x00"
        full = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", len(text)) + text
        frag_size = 24
        frags = [full[i : i + frag_size] for i in range(0, len(full), frag_size)]
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=frags,
            sample_size=len(full),
            fragment_size=frag_size,
            starting_nums=list(range(1, len(frags) + 1)),
        )
        return [{"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0} for pkt in pkts]

    if op == "b5.frag_conflicting_sample_size":
        frag1 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 56) + b"C" * 24
        frag2 = b"D" * 32
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag1, frag2],
            sample_size=64,
            sample_sizes=[64, 65536],
            fragment_size=32,
            starting_nums=[1, 2],
        )
        return [{"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 12.0} for pkt in pkts]

    if op == "b5.frag_overlapping_huge_count":
        frag1 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 12) + b"SHORT_16"
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag1],
            sample_size=320,
            fragment_size=32,
            starting_nums=[1],
            fragments_in_submessage=[10],
        )
        return [{"bytes": pkts[0], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 0.0}]

    if op == "b5.frag_data_and_frag_same_sn":
        frag1 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 56) + b"E" * 24
        frag2 = b"F" * 31 + b"\x00"
        f_pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag1, frag2],
            sample_size=64,
            fragment_size=32,
            starting_nums=[1, 2],
        )
        data_pkt = build_rtps_data_packet(
            template,
            seq_num=seq,
            encapsulation_kind=ENCAP_CDR_LE,
            cdr_payload=_cdr_string(b"COLLIDE_DATA_SAME_SN"),
        )
        return [
            {"bytes": f_pkts[0], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0},
            {"bytes": data_pkt, "submessage_kind": "DATA", "seq_num": seq, "delay_ms": 10.0},
            {"bytes": f_pkts[1], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0},
        ]

    if op == "b5.frag_key_flag_inline_qos":
        iqos = build_inline_qos([(PID_KEY_HASH, b"\x99" * 8)], include_sentinel=False, declared_len_override=0x1000)
        frag0 = ENCAP_CDR_LE + b"\x00\x00" + b"K" * 16
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag0],
            sample_size=64,
            fragment_size=32,
            starting_nums=[1],
            data_frag_flags=(FLAG_ENDIAN_LE | FLAG_INLINE_QOS | FLAG_FRAG_KEY_PRESENT),
            inline_qos=iqos,
        )
        return [{"bytes": pkts[0], "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 0.0}]

    if op == "b5.frag_complex_bounded_over_256":
        over_ns = b"/" + (b"Y" * 299)
        full = ENCAP_CDR_LE + b"\x00\x00" + _build_node_entities_info_cdr(over_ns, b"frag_node")
        frag_size = 128
        frags = [full[i : i + frag_size] for i in range(0, len(full), frag_size)]
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=frags,
            sample_size=len(full),
            fragment_size=frag_size,
            starting_nums=list(range(1, len(frags) + 1)),
        )
        return [{"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0} for pkt in pkts]

    if op == "b5.frag_pool_exhaustion_burst":
        burst_n = int(mutation_spec.get("burst_count", 80))
        # Non-overlapping base SN (+25) avoids colliding with publisher's HEALTH probes (seq=2..6)
        burst_base = template.writer_seq_num + max(25, int(mutation_spec.get("seq_offset", 25)))
        frag0 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 1048560) + (b"P" * 24)
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=burst_base,
            fragments=[frag0] * burst_n,
            seq_nums=[burst_base + i for i in range(burst_n)],
            sample_size=1048576,  # 1 MiB declared per incomplete sequence
            fragment_size=1024,
            starting_nums=[1] * burst_n,
        )
        return [
            {"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": burst_base + i, "delay_ms": 2.0}
            for i, pkt in enumerate(pkts)
        ]

    raise ValueError(f"unsupported S5 wire operator: {op}")


class S5MutationProvider:
    """MutationProvider (`prepare`) mapping a Scenario to a concrete S5 wire mutation plan."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(getattr(scenario, "parameters", None) or {})
        operator_id = str(params["operator_id"])
        nonce = str(params.get("nonce", "s5case"))
        topic = str(params.get("topic", f"/r2f_s5_{nonce}"))

        if operator_id == "composed.depth2":
            mspec = dict(params["mutation_spec"])
            mspec.setdefault("operator_id", "composed.depth2")
            mspec.setdefault("seq_offset", int(params.get("seq_offset", 1)))
            return {
                "operator_id": "composed.depth2",
                "operator_chain": str(params.get("operator_chain", "composed.depth2")),
                "family": str(params.get("family", "S5.B2")),
                "capabilities": list(params.get("capabilities", [])),
                "target_id": str(getattr(scenario, "target_id", WIRE_CDR_BOUNDS_TARGET)),
                "msg_type": str(params["msg_type"]),
                "expect_invalid": bool(params.get("expect_invalid", True)),
                "reliability": str(params.get("reliability", "reliable")),
                "mode": str(params.get("mode", "single_shot")),
                "pub_rmw": params.get("pub_rmw"),
                "sub_rmw": params.get("sub_rmw"),
                "pub_variant": str(params.get("pub_variant", "normal")),
                "nonce": nonce,
                "topic": topic,
                "mutation_spec": mspec,
            }

        op = get_s5_operator(operator_id)
        reliability = str(params.get("reliability", op.reliability))
        mode = str(params.get("mode", op.mode))
        mspec = dict(params.get("mutation_spec") or {})
        mspec.setdefault("operator_id", op.operator_id)
        mspec.setdefault("seq_offset", int(params.get("seq_offset", 1)))
        return {
            "operator_id": op.operator_id,
            "operator_chain": str(params.get("operator_chain", op.operator_id)),
            "family": op.family,
            "capabilities": list(op.capabilities),
            "target_id": op.target_id,
            "msg_type": str(params.get("msg_type", op.msg_type)),
            "expect_invalid": bool(params.get("expect_invalid", op.expect_invalid)),
            "reliability": reliability,
            "mode": mode,
            "pub_rmw": params.get("pub_rmw"),
            "sub_rmw": params.get("sub_rmw"),
            "pub_variant": str(params.get("pub_variant", op.pub_variant)),
            "nonce": nonce,
            "topic": topic,
            "mutation_spec": mspec,
        }
