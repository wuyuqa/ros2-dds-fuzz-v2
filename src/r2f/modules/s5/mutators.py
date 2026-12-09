"""S5_WIRE_CDR_PAYLOAD mutator catalog mapped strictly to DDS_three S5.B1-S5.B5."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Mapping

from r2f.runtime.rtps_wire_carrier import (
    ENCAP_CDR2_LE,
    ENCAP_CDR_BE,
    ENCAP_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_KEY_PRESENT,
    RtpsDataTemplate,
    build_rtps_data_frag_packets,
    build_rtps_data_packet,
)
from .targets import WIRE_CDR_BOUNDS_TARGET, WIRE_CDR_INTEROP_TARGET


@dataclass(frozen=True)
class S5Operator:
    operator_id: str
    family: str
    target_id: str
    msg_type: str
    description: str
    expect_invalid: bool = True
    reliability: str = "reliable"


S5_OPERATORS: dict[str, S5Operator] = {
    op.operator_id: op
    for op in (
        # S5.B1: CDR/XCDR layout, encapsulation, endianness, padding
        S5Operator(
            operator_id="b1.encap_cdr_be_mismatch",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Flip encapsulation to CDR_BE while keeping LE string length (swapped huge length).",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_cdr_be_valid",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Valid CDR_BE encoded String payload for cross-RMW endianness interop check.",
            expect_invalid=False,
        ),
        S5Operator(
            operator_id="b1.encap_xcdr2_mismatch",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Switch encapsulation kind to XCDR2_LE (0x0007) with CDR1 payload.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.encap_unknown_kind",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Unknown CDR encapsulation kind (0xFFFE) with String payload.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b1.padding_misaligned_options",
            family="S5.B1",
            target_id=WIRE_CDR_INTEROP_TARGET,
            msg_type="String",
            description="Corrupt encapsulation padding options (0x0003) and unaligned 3-byte tail.",
            expect_invalid=True,
        ),
        # S5.B2: Serialized size, length, bounds, truncation
        S5Operator(
            operator_id="b2.str_len_zero",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with declared length 0 (violates mandatory NUL terminator).",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_one_no_nul",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with declared length 1 and non-NUL byte 'A'.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_256_truncated",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length 256 with only 16 trailing bytes.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_plus_one_truncated",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length len+1 beyond remaining packet buffer.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_int32_max",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length 0x7FFFFFFF with 8-byte body.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.str_len_uint32_max",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String declaring length 0xFFFFFFFF (len+1 integer wraparound).",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.seq_len_uint32_max",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="UInt8MultiArray",
            description="UInt8MultiArray declaring data sequence length 0xFFFFFFFF with 4 bytes.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b2.payload_truncated_encap_only",
            family="S5.B2",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA submessage truncated to 2 bytes inside encapsulation header.",
            expect_invalid=True,
        ),
        # S5.B3: Primitive normalization
        S5Operator(
            operator_id="b3.bool_non_canonical_255",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="Bool",
            description="CDR Bool carrying non-canonical byte 0xFF instead of 0x00/0x01.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.bool_non_canonical_2",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="Bool",
            description="CDR Bool carrying non-canonical byte 0x02 instead of 0x00/0x01.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.str_missing_nul_terminator",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with exact declared length 12 but missing trailing NUL byte.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.str_embedded_nul",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="CDR String with embedded NUL byte inside declared length 12.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b3.float64_nan",
            family="S5.B3",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="Float64",
            description="CDR Float64 carrying IEEE-754 signaling NaN payload.",
            expect_invalid=False,
        ),
        # S5.B4: Key-only CDR & DATA flags
        S5Operator(
            operator_id="b4.key_only_truncated",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="RTPS DATA with KEY_PRESENT (K=1, D=0) and truncated 2-byte payload.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b4.data_and_key_both_set",
            family="S5.B4",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Illegal RTPS DATA with both D and K flags set (0x0D) and truncated payload.",
            expect_invalid=True,
        ),
        # S5.B5: DATA_FRAG fragmentation, reassembly & recovery
        S5Operator(
            operator_id="b5.frag_sample_size_huge",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG declaring sampleSize=0x7FFFFFFF with 16-byte fragment.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_size_zero",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG declaring fragmentSize=0 (division-by-zero / loop guard).",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_out_of_order_dup_missing_tail",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Out-of-order + duplicate DATA_FRAG with missing final fragment followed by health probes.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_starting_num_overflow",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="DATA_FRAG with fragmentStartingNum=0xFFFFFFFF and fragmentsInSubmessage=0xFFFF.",
            expect_invalid=True,
        ),
        S5Operator(
            operator_id="b5.frag_valid_reassembly_control",
            family="S5.B5",
            target_id=WIRE_CDR_BOUNDS_TARGET,
            msg_type="String",
            description="Valid 2-fragment DATA_FRAG String to verify reassembly path works.",
            expect_invalid=False,
        ),
    )
}


def get_s5_operator(operator_id: str) -> S5Operator:
    if operator_id not in S5_OPERATORS:
        raise KeyError(f"unknown S5 operator: {operator_id}")
    return S5_OPERATORS[operator_id]


def materialize_wire_packets(
    template: RtpsDataTemplate,
    mutation_spec: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Build concrete RTPS UDP packet(s) from a captured template and S5 mutation spec."""
    op = str(mutation_spec["operator_id"])
    seq = template.writer_seq_num + int(mutation_spec.get("seq_offset", 1))

    def _one(pkt: bytes, kind: str = "DATA", s: int = seq, delay_ms: float = 0.0) -> list[dict[str, Any]]:
        return [{"bytes": pkt, "submessage_kind": kind, "seq_num": s, "delay_ms": delay_ms}]

    # --- S5.B1 ---
    if op == "b1.encap_cdr_be_mismatch":
        # Keep LE length (e.g., 0x00000010 -> 0x10000000 in BE) while declaring CDR_BE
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
        # Encapsulation options 0x0003 claims 3 padding bytes on a 3-byte unaligned payload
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

    # --- S5.B2 ---
    if op == "b2.str_len_zero":
        cdr = struct.pack("<I", 0)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.str_len_one_no_nul":
        cdr = struct.pack("<I", 1) + b"A"
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                encapsulation_kind=ENCAP_CDR_LE,
                cdr_payload=cdr,
                pad_to_4=False,
            )
        )

    if op == "b2.str_len_256_truncated":
        cdr = struct.pack("<I", 256) + b"A" * 16
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.str_len_plus_one_truncated":
        body = b"SHORT_STR_12"  # 12 bytes, declare 13
        cdr = struct.pack("<I", len(body) + 1) + body
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                encapsulation_kind=ENCAP_CDR_LE,
                cdr_payload=cdr,
                pad_to_4=False,
            )
        )

    if op == "b2.str_len_int32_max":
        cdr = struct.pack("<I", 0x7FFFFFFF) + b"OVERFLOW"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.str_len_uint32_max":
        cdr = struct.pack("<I", 0xFFFFFFFF) + b"WRAPARND"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.seq_len_uint32_max":
        # UInt8MultiArray CDR_LE:
        # layout.dim sequence len = 0 (4B), layout.data_offset = 0 (4B), data sequence len = 0xFFFFFFFF (4B) + 4B
        cdr = struct.pack("<III", 0, 0, 0xFFFFFFFF) + b"\x41\x42\x43\x44"
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b2.payload_truncated_encap_only":
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                raw_serialized_payload=b"\x00\x01",
                pad_to_4=False,
            )
        )

    # --- S5.B3 ---
    if op == "b3.bool_non_canonical_255":
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                encapsulation_kind=ENCAP_CDR_LE,
                cdr_payload=b"\xff",
                pad_to_4=False,
            )
        )

    if op == "b3.bool_non_canonical_2":
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                encapsulation_kind=ENCAP_CDR_LE,
                cdr_payload=b"\x02",
                pad_to_4=False,
            )
        )

    if op == "b3.str_missing_nul_terminator":
        raw_str = b"NO_NUL_HEREX"
        cdr = struct.pack("<I", len(raw_str)) + raw_str
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b3.str_embedded_nul":
        raw_str = b"ABC\x00DEFGH\x00\x00\x00"
        cdr = struct.pack("<I", len(raw_str)) + raw_str
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    if op == "b3.float64_nan":
        # Signaling NaN in LE IEEE-754 float64
        cdr = struct.pack("<Q", 0x7FF8000000000001)
        return _one(build_rtps_data_packet(template, seq_num=seq, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=cdr))

    # --- S5.B4 ---
    if op == "b4.key_only_truncated":
        flags = FLAG_ENDIAN_LE | FLAG_KEY_PRESENT  # K=1, D=0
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
        flags = FLAG_ENDIAN_LE | FLAG_DATA_PRESENT | FLAG_KEY_PRESENT  # D=1 and K=1 (illegal in RTPS)
        return _one(
            build_rtps_data_packet(
                template,
                seq_num=seq,
                data_flags=flags,
                raw_serialized_payload=b"\x00\x01\x00\x00\x04\x00",
                pad_to_4=False,
            )
        )

    # --- S5.B5 ---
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
        frag1 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 88) + b"A" * 24  # 32 bytes
        frag2 = b"B" * 32  # 32 bytes; fragment 3 is intentionally omitted
        pkts = build_rtps_data_frag_packets(
            template,
            seq_num=seq,
            fragments=[frag2, frag2, frag1],
            sample_size=96,
            fragment_size=32,
            starting_nums=[2, 2, 1],
        )
        return [
            {"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 15.0}
            for pkt in pkts
        ]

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
        return [
            {"bytes": pkt, "submessage_kind": "DATA_FRAG", "seq_num": seq, "delay_ms": 10.0}
            for pkt in pkts
        ]

    raise ValueError(f"unsupported S5 wire operator: {op}")


class S5MutationProvider:
    """MutationProvider (`prepare`) mapping a Scenario to a concrete S5 wire mutation plan."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(getattr(scenario, "parameters", None) or {})
        operator_id = str(params["operator_id"])
        op = get_s5_operator(operator_id)
        nonce = str(params.get("nonce", "s5case"))
        reliability = str(params.get("reliability", op.reliability))
        topic = str(params.get("topic", f"/r2f_s5_{nonce}"))
        return {
            "operator_id": op.operator_id,
            "family": op.family,
            "target_id": op.target_id,
            "msg_type": op.msg_type,
            "expect_invalid": op.expect_invalid,
            "reliability": reliability,
            "nonce": nonce,
            "topic": topic,
            "mutation_spec": {
                "operator_id": op.operator_id,
                "seq_offset": int(params.get("seq_offset", 1)),
            },
        }
