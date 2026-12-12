"""S3_RTPS_DELIVERY_TEMPORAL bidirectional control & temporal mutators (DDS_three S3.B1-S3.B4)."""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass
from typing import Any, Mapping

from r2f.runtime.rtps_wire_carrier import (
    ENCAP_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_FINAL,
    FLAG_LIVELINESS,
    RtpsControlTemplate,
    RtpsDataTemplate,
    build_rtps_acknack_packet,
    build_rtps_data_frag_packets,
    build_rtps_data_packet,
    build_rtps_gap_packet,
    build_rtps_heartbeat_frag_packet,
    build_rtps_heartbeat_packet,
    build_rtps_info_ts_submessage,
    build_rtps_nack_frag_packet,
)
from .targets import DELIVERY_CONTROL_SM_TARGET, DELIVERY_TEMPORAL_QOS_TARGET


def _cdr_string(text: bytes) -> bytes:
    raw = text if text.endswith(b"\x00") else (text + b"\x00")
    return struct.pack("<I", len(raw)) + raw


@dataclass(frozen=True)
class S3Operator:
    operator_id: str
    family: str
    target_id: str
    target_direction: str  # "reader" | "writer" | "both" | "qos_temporal"
    description: str
    capabilities: tuple[str, ...]
    reliability: str = "reliable"
    durability: str = "volatile"
    history: str = "keep_last"
    depth: int = 16
    deadline_ms: int | None = None
    lifespan_ms: int | None = None
    liveliness: str | None = None
    liveliness_lease_ms: int | None = None
    late_joiner_delay_sec: float = 0.0
    seed_count: int = 2
    seed_payload_bytes: int = 0
    pub_burst_count: int | None = None
    temporal_pause_sec: float | None = None
    expect_callback: str | None = None
    expect_min_seeds: int = 1
    allow_seq_collision: bool = False


S3_OPERATORS: dict[str, S3Operator] = {
    op.operator_id: op
    for op in (
        # ==================== S3.B1: Reader-targeted HEARTBEAT / GAP / HEARTBEAT_FRAG ====================
        S3Operator(
            operator_id="s3.b1.hb_first_gt_last",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="HEARTBEAT with firstSN > lastSN (inverted range) and F=0 requesting ACKNACK.",
            capabilities=("S3.B1.heartbeat_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.hb_negative_sn",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="HEARTBEAT with negative firstSN=-1 and lastSN=0x7FFFFFFF (F=0).",
            capabilities=("S3.B1.heartbeat_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.hb_huge_64bit_gap",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="HEARTBEAT declaring 64-bit lastSN=0x7FFFFFFF00000001 to stress missing-SN tracking.",
            capabilities=("S3.B1.heartbeat_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.hb_count_int32_wrap",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="HEARTBEAT count signed 32-bit wraparound (0x7FFFFFFF -> -0x80000000 -> 0).",
            capabilities=("S3.B1.heartbeat_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.hb_nonfinal_storm",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="Burst of 16 HEARTBEAT(F=0) with advancing count & missing window [base+50..base+300].",
            capabilities=("S3.B1.heartbeat_flags_storm",),
        ),
        S3Operator(
            operator_id="s3.b1.gap_negative_inverted",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="GAP with negative gapStart=-5, bitmapBase=-1, numBits=256 full bitmap.",
            capabilities=("S3.B1.gap_eviction_corrupt",),
        ),
        S3Operator(
            operator_id="s3.b1.gap_numbits_257_truncated",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="GAP declaring numBits=257 (>256 RTPS limit) with 0 bitmap words (truncated OOB read).",
            capabilities=("S3.B1.gap_eviction_corrupt",),
        ),
        S3Operator(
            operator_id="s3.b1.gap_numbits_uint32_max",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="GAP declaring numBits=0xFFFFFFFF with 1 bitmap word ((numBits+31)/32 overflow).",
            capabilities=("S3.B1.gap_eviction_corrupt",),
        ),
        S3Operator(
            operator_id="s3.b1.gap_huge_future_range",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="GAP spanning non-overlapping future range [base+50 .. base+1000000].",
            capabilities=("S3.B1.gap_eviction_corrupt",),
        ),
        S3Operator(
            operator_id="s3.b1.hb_frag_zero_and_max",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="HEARTBEAT_FRAG with lastFragmentNum=0 followed by 0xFFFFFFFF on base+30.",
            capabilities=("S3.B1.heartbeat_frag_mismatch",),
        ),
        # ==================== S3.B1: Writer-targeted ACKNACK / NACK_FRAG ====================
        S3Operator(
            operator_id="s3.b1.acknack_numbits_257_truncated",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted ACKNACK declaring numBits=257 (>256) with 0 bitmap words.",
            capabilities=("S3.B1.acknack_bitmap_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.acknack_numbits_uint32_max",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted ACKNACK declaring numBits=0xFFFFFFFF with 1 bitmap word.",
            capabilities=("S3.B1.acknack_bitmap_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.acknack_negative_base",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted ACKNACK with negative bitmapBase=-10 and full 256-bit NACK bitmap.",
            capabilities=("S3.B1.acknack_bitmap_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.acknack_truncated_no_count",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted ACKNACK truncated before trailing count field (numBits=64, 0 words).",
            capabilities=("S3.B1.acknack_bitmap_bounds",),
        ),
        S3Operator(
            operator_id="s3.b1.acknack_retransmit_storm",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted 8x ACKNACK(F=0) requesting all 256 SNs from 16KB cached samples (amplification test).",
            capabilities=("S3.B1.acknack_retransmit_storm",),
            seed_count=4,
            seed_payload_bytes=16384,
        ),
        S3Operator(
            operator_id="s3.b1.nack_frag_numbits_uint32_max",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted NACK_FRAG against 70KB fragmented cache declaring numBits=0xFFFFFFFF.",
            capabilities=("S3.B1.nack_frag_malformed",),
            seed_count=2,
            seed_payload_bytes=70000,
        ),
        S3Operator(
            operator_id="s3.b1.nack_frag_base_zero_and_max",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted NACK_FRAG with fragmentNumberState base=0 and 0xFFFFFFFF on 70KB sample.",
            capabilities=("S3.B1.nack_frag_malformed",),
            seed_count=2,
            seed_payload_bytes=70000,
        ),
        S3Operator(
            operator_id="s3.b1.nack_frag_truncated_no_count",
            family="S3.B1",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="writer",
            description="Writer-targeted truncated NACK_FRAG (numBits=128, 0 words, missing count).",
            capabilities=("S3.B1.nack_frag_malformed",),
            seed_count=2,
            seed_payload_bytes=70000,
        ),
        # ==================== S3.B2: Sample Visibility & Late Joiner ====================
        S3Operator(
            operator_id="s3.b2.late_joiner_transient_local",
            family="S3.B2",
            target_id=DELIVERY_TEMPORAL_QOS_TARGET,
            target_direction="qos_temporal",
            description="TRANSIENT_LOCAL late joiner (0.6s delay) verifying full delivery of 4 cached historical samples.",
            capabilities=("S3.B2.late_joiner_transient_local",),
            durability="transient_local",
            late_joiner_delay_sec=0.6,
            seed_count=4,
            expect_min_seeds=4,
        ),
        S3Operator(
            operator_id="s3.b2.dup_ooo_invalid_info_ts",
            family="S3.B2",
            target_id=DELIVERY_TEMPORAL_QOS_TARGET,
            target_direction="reader",
            description="Out-of-order & duplicate DATA with invalid/extreme INFO_TS timestamps at non-overlapping SN.",
            capabilities=("S3.B2.dup_reorder_visibility",),
        ),
        # ==================== S3.B3: Liveliness / Deadline / Lifespan Timers & Callbacks ====================
        S3Operator(
            operator_id="s3.b3.deadline_missed_callback",
            family="S3.B3",
            target_id=DELIVERY_TEMPORAL_QOS_TARGET,
            target_direction="qos_temporal",
            description="100ms Deadline QoS with 0.7s silence verifying requested/offered_deadline_missed callbacks.",
            capabilities=("S3.B3.deadline_qos_callback",),
            deadline_ms=100,
            temporal_pause_sec=0.7,
            expect_callback="deadline",
        ),
        S3Operator(
            operator_id="s3.b3.liveliness_manual_lease_expiry",
            family="S3.B3",
            target_id=DELIVERY_TEMPORAL_QOS_TARGET,
            target_direction="qos_temporal",
            description="MANUAL_BY_TOPIC 200ms liveliness lease with 0.8s pause verifying liveliness_changed/lost callbacks.",
            capabilities=("S3.B3.liveliness_lease_callback",),
            liveliness="manual_by_topic",
            liveliness_lease_ms=200,
            temporal_pause_sec=0.8,
            expect_callback="liveliness",
        ),
        S3Operator(
            operator_id="s3.b3.heartbeat_liveliness_spoof",
            family="S3.B3",
            target_id=DELIVERY_TEMPORAL_QOS_TARGET,
            target_direction="reader",
            description="Spoofed HEARTBEAT(L=1, F=1) with inverted SNs under MANUAL_BY_TOPIC 250ms liveliness.",
            capabilities=("S3.B3.heartbeat_liveliness_spoof",),
            liveliness="manual_by_topic",
            liveliness_lease_ms=250,
        ),
        S3Operator(
            operator_id="s3.b3.lifespan_extreme_info_ts",
            family="S3.B3",
            target_id=DELIVERY_TEMPORAL_QOS_TARGET,
            target_direction="reader",
            description="200ms Lifespan QoS receiving DATA with past (sec=-1) and far-future (sec=0x7FFFFFFF) INFO_TS.",
            capabilities=("S3.B3.lifespan_expiry_info_ts",),
            lifespan_ms=200,
        ),
        # ==================== S3.B4: History / Cache / Backpressure / Fragmented History ====================
        S3Operator(
            operator_id="s3.b4.keep_last1_frag_then_gap",
            family="S3.B4",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="KEEP_LAST(1): incomplete DATA_FRAG followed by GAP + HEARTBEAT advancing firstSN past it.",
            capabilities=("S3.B4.frag_gap_history_consistency", "S3.B4.keep_last_depth1_eviction"),
            history="keep_last",
            depth=1,
        ),
        S3Operator(
            operator_id="s3.b4.keep_last1_rapid_overwrite",
            family="S3.B4",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="qos_temporal",
            description="KEEP_LAST(1) rapid 40-message overwrite burst checking cache eviction stability.",
            capabilities=("S3.B4.keep_last_depth1_eviction",),
            history="keep_last",
            depth=1,
            pub_burst_count=40,
        ),
        S3Operator(
            operator_id="s3.b4.keep_all_backpressure_burst",
            family="S3.B4",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="qos_temporal",
            description="KEEP_ALL + RELIABLE 60-message burst testing backpressure and queue stability.",
            capabilities=("S3.B4.keep_all_backpressure",),
            history="keep_all",
            pub_burst_count=60,
        ),
        S3Operator(
            operator_id="s3.b4.frag_gap_hb_multi_sn_evict",
            family="S3.B4",
            target_id=DELIVERY_CONTROL_SM_TARGET,
            target_direction="reader",
            description="5 incomplete DATA_FRAG (base+20..+24) -> GAP all -> HEARTBEAT(firstSN=base+25) -> late DATA_FRAG(base+21).",
            capabilities=("S3.B4.frag_gap_history_consistency",),
            history="keep_last",
            depth=4,
        ),
    )
}


def get_s3_operator(operator_id: str) -> S3Operator:
    if operator_id not in S3_OPERATORS:
        raise KeyError(f"unknown S3 operator: {operator_id}")
    return S3_OPERATORS[operator_id]


def _pick_ack_source(
    data_tpl: RtpsDataTemplate,
    ack_tpl: RtpsControlTemplate | None,
) -> RtpsControlTemplate | RtpsDataTemplate:
    return ack_tpl if ack_tpl is not None else data_tpl


def _materialize_s3_composed(
    data_tpl: RtpsDataTemplate,
    ack_tpl: RtpsControlTemplate | None,
    hb_tpl: RtpsControlTemplate | None,
    mutation_spec: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Materialize a Depth-2+ multi-step RTPS control sequence (non-overlapping SNs)."""
    base = data_tpl.writer_seq_num + int(mutation_spec.get("seq_offset", 25))
    hb_cnt = (hb_tpl.count if hb_tpl else 10) + 10
    ack_cnt = (ack_tpl.count if ack_tpl else 10) + 10
    ack_src = _pick_ack_source(data_tpl, ack_tpl)
    steps = list(mutation_spec.get("steps") or [])
    out: list[dict[str, Any]] = []

    for i, st in enumerate(steps):
        kind = str(st["kind"])
        delay = float(st.get("delay_ms", 12.0))
        if kind == "data_frag_incomplete":
            sn = base + int(st.get("sn_delta", 0))
            ss = int(st.get("sample_size", 256))
            fs = int(st.get("frag_size", 32))
            f0 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", max(16, ss - 16)) + (b"S" * 24)
            pkt = build_rtps_data_frag_packets(
                data_tpl, seq_num=sn, fragments=[f0], sample_size=ss, fragment_size=fs, starting_nums=[int(st.get("frag_start", 1))]
            )[0]
            out.append({"bytes": pkt, "dst": "reader", "submessage_kind": "DATA_FRAG", "delay_ms": delay})
        elif kind == "gap":
            gs = int(st.get("gap_start", base))
            bb = int(st.get("bitmap_base", base + 5))
            nb = int(st.get("num_bits", 32))
            words = list(st.get("bitmap_words", [0xFFFFFFFF]))
            pkt = build_rtps_gap_packet(data_tpl, gap_start=gs, bitmap_base=bb, num_bits=nb, bitmap_words=words)
            out.append({"bytes": pkt, "dst": "reader", "submessage_kind": "GAP", "delay_ms": delay})
        elif kind == "heartbeat":
            fsn = int(st.get("first_sn", base))
            lsn = int(st.get("last_sn", base + 10))
            fl = int(st.get("flags", FLAG_ENDIAN_LE))
            cnt = int(st.get("count_override", hb_cnt + i))
            pkt = build_rtps_heartbeat_packet(data_tpl, first_sn=fsn, last_sn=lsn, count=cnt, flags=fl)
            out.append({"bytes": pkt, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": delay})
        elif kind == "heartbeat_frag":
            sn = base + int(st.get("sn_delta", 0))
            lfn = int(st.get("last_frag_num", 0xFFFFFFFF))
            pkt = build_rtps_heartbeat_frag_packet(data_tpl, writer_sn=sn, last_fragment_num=lfn, count=hb_cnt + i)
            out.append({"bytes": pkt, "dst": "reader", "submessage_kind": "HEARTBEAT_FRAG", "delay_ms": delay})
        elif kind == "acknack":
            bb = int(st.get("bitmap_base", 1))
            nb = int(st.get("num_bits", 256))
            words = st.get("bitmap_words")
            pkt = build_rtps_acknack_packet(
                ack_src,
                bitmap_base=bb,
                num_bits=nb,
                bitmap_words=words,
                count=ack_cnt + i,
                flags=int(st.get("flags", FLAG_ENDIAN_LE)),
                include_count=bool(st.get("include_count", True)),
            )
            out.append({"bytes": pkt, "dst": "writer", "submessage_kind": "ACKNACK", "delay_ms": delay})
        elif kind == "nack_frag":
            sn = int(st.get("writer_sn", 1))
            bb = int(st.get("bitmap_base", 1))
            nb = int(st.get("num_bits", 64))
            words = st.get("bitmap_words")
            pkt = build_rtps_nack_frag_packet(
                ack_src,
                writer_sn=sn,
                bitmap_base=bb,
                num_bits=nb,
                bitmap_words=words,
                count=ack_cnt + i,
                include_count=bool(st.get("include_count", True)),
            )
            out.append({"bytes": pkt, "dst": "writer", "submessage_kind": "NACK_FRAG", "delay_ms": delay})
        elif kind == "data_same_sn":
            sn = base + int(st.get("sn_delta", 0))
            pkt = build_rtps_data_packet(data_tpl, seq_num=sn, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=_cdr_string(b"S3_EVO_DATA"))
            out.append({"bytes": pkt, "dst": "reader", "submessage_kind": "DATA", "delay_ms": delay})
    return out


S3_BFS_PRIMITIVES: tuple[tuple[str, str], ...] = (
    ("heartbeat_wrap", "S3.B1"),
    ("acknack_bounds", "S3.B1"),
    ("nack_frag_bounds", "S3.B1"),
    ("gap_evict", "S3.B4"),
    ("data_frag_incomplete", "S3.B4"),
    ("heartbeat_frag", "S3.B4"),
    ("data_same_sn", "S3.B4"),
)


def _s3_step_from_primitive(prim: str, rng: random.Random) -> tuple[dict[str, Any], list[str], str]:
    if prim == "acknack_bounds":
        return (
            {
                "kind": "acknack",
                "bitmap_base": rng.choice([-1, 0, 1, 0x7FFFFFFF]),
                "num_bits": rng.choice([0, 64, 257, 0xFFFFFFFF]),
                "bitmap_words": [0xFFFFFFFF],
                "include_count": True,
                "delay_ms": 10.0,
            },
            ["S3.B1.acknack_bitmap_bounds"],
            "writer",
        )
    if prim == "nack_frag_bounds":
        return (
            {
                "kind": "nack_frag",
                "writer_sn": rng.choice([0, 1, 2, 0x7FFFFFFF]),
                "bitmap_base": rng.choice([0, 1, 0xFFFFFFFF]),
                "num_bits": rng.choice([0, 64, 257, 0xFFFFFFFF]),
                "bitmap_words": [0xFFFFFFFF],
                "include_count": True,
                "delay_ms": 10.0,
            },
            ["S3.B1.nack_frag_malformed"],
            "writer",
        )
    if prim == "data_frag_incomplete":
        return (
            {
                "kind": "data_frag_incomplete",
                "sn_delta": rng.choice([1, 2, 4]),
                "frag_start": 1,
                "frag_count": 1,
                "frag_size": 64,
                "sample_size": 256,
                "delay_ms": 10.0,
            },
            ["S3.B4.frag_gap_hb_eviction"],
            "reader",
        )
    if prim == "gap_evict":
        return (
            {
                "kind": "gap",
                "gap_start": rng.choice([1, 2, 10]),
                "bitmap_base": rng.choice([2, 8, 50]),
                "num_bits": rng.choice([0, 16, 64]),
                "bitmap_words": [0xFFFFFFFF],
                "delay_ms": 10.0,
            },
            ["S3.B1.gap_bitmap_bounds"],
            "reader",
        )
    if prim == "heartbeat_frag":
        return (
            {
                "kind": "heartbeat_frag",
                "writer_sn": rng.choice([1, 2, 4]),
                "last_frag": rng.choice([0, 4, 0xFFFFFFFF]),
                "count": 1,
                "delay_ms": 10.0,
            },
            ["S3.B4.frag_gap_hb_eviction"],
            "reader",
        )
    if prim == "data_same_sn":
        return (
            {"kind": "data_same_sn", "sn_delta": rng.choice([1, 2]), "delay_ms": 10.0},
            ["S3.B4.keep_last_frag_eviction"],
            "reader",
        )
    return (
        {
            "kind": "heartbeat",
            "first_sn": rng.choice([0x7FFFFFFF, 1]),
            "last_sn": rng.choice([-1, 0x7FFFFFFF]),
            "count": 0x7FFFFFFF,
            "flags": 0x05,
            "delay_ms": 10.0,
        },
        ["S3.B1.heartbeat_sn_count_bounds"],
        "reader",
    )


def generate_s3_evolved_case(
    rng: random.Random,
    *,
    evolution_index: int,
    rmws: list[str],
    seed: int = 0,
    bfs_ops: Sequence[str] | None = None,
    rmw_override: str | None = None,
    depth_override: int | None = None,
) -> dict[str, Any]:
    """Deterministically synthesize a Depth-2/3 multi-step RTPS control sequence."""
    rmw = str(rmw_override) if rmw_override else rmws[evolution_index % len(rmws)]
    history = rng.choice(["keep_last", "keep_last", "keep_all"])
    depth_q = rng.choice([1, 4, 16]) if history == "keep_last" else 16

    if bfs_ops:
        steps: list[dict[str, Any]] = []
        caps: list[str] = []
        dirs: set[str] = set()
        for prim in bfs_ops:
            st, st_caps, st_dir = _s3_step_from_primitive(str(prim), rng)
            steps.append(st)
            caps.extend(st_caps)
            dirs.add(st_dir)
        direction = "both" if len(dirs) > 1 else (next(iter(dirs)) if dirs else "reader")
        depth_val = int(depth_override or len(bfs_ops))
        chain = "s3.bfs." + "+".join(str(p) for p in bfs_ops)
        return {
            "depth": depth_val,
            "operator_id": "s3.composed.depth2",
            "operator_chain": chain,
            "family": "S3.B4" if any(s["kind"] in ("data_frag_incomplete", "heartbeat_frag", "data_same_sn") for s in steps) else "S3.B1",
            "capabilities": sorted(set(caps)),
            "target_id": DELIVERY_CONTROL_SM_TARGET,
            "target_direction": direction,
            "rmw": rmw,
            "reliability": "reliable",
            "durability": "volatile",
            "history": history,
            "depth_qos": depth_q,
            "seed_count": 2,
            "seed_payload_bytes": 70000 if any(s["kind"] == "nack_frag" for s in steps) else 0,
            "seed": seed,
            "mutation_spec": {
                "operator_id": "s3.composed.depth2",
                "seq_offset": 25,
                "steps": steps,
            },
        }

    depth = depth_q
    direction = rng.choice(["reader", "writer", "both"])

    n_steps = rng.randint(2, 4)
    steps: list[dict[str, Any]] = []
    caps: list[str] = []

    for _ in range(n_steps):
        if direction == "writer" or (direction == "both" and rng.random() < 0.5):
            k = rng.choice(["acknack", "nack_frag"])
            if k == "acknack":
                nb = rng.choice([0, 1, 64, 256, 257, 0xFFFFFFFF])
                steps.append({
                    "kind": "acknack",
                    "bitmap_base": rng.choice([-1, 0, 1, 0x7FFFFFFF]),
                    "num_bits": nb,
                    "bitmap_words": rng.choice([[], [0xFFFFFFFF], [0xFFFFFFFF, 0xFFFFFFFF]]),
                    "include_count": rng.random() < 0.8,
                    "delay_ms": 10.0,
                })
                caps.append("S3.B1.acknack_bitmap_bounds")
            else:
                steps.append({
                    "kind": "nack_frag",
                    "writer_sn": rng.choice([0, 1, 2, 0x7FFFFFFF]),
                    "bitmap_base": rng.choice([0, 1, 0xFFFFFFFF]),
                    "num_bits": rng.choice([0, 64, 257, 0xFFFFFFFF]),
                    "bitmap_words": rng.choice([[], [0xFFFFFFFF]]),
                    "include_count": rng.random() < 0.8,
                    "delay_ms": 10.0,
                })
                caps.append("S3.B1.nack_frag_malformed")
        else:
            k = rng.choice(["data_frag_incomplete", "gap", "heartbeat", "heartbeat_frag", "data_same_sn"])
            if k == "data_frag_incomplete":
                steps.append({
                    "kind": "data_frag_incomplete",
                    "sn_delta": rng.choice([0, 1, 2]),
                    "sample_size": rng.choice([128, 1024, 65536]),
                    "frag_size": rng.choice([32, 64]),
                    "frag_start": rng.choice([1, 2]),
                    "delay_ms": 10.0,
                })
                caps.append("S3.B4.frag_gap_history_consistency")
            elif k == "gap":
                steps.append({
                    "kind": "gap",
                    "gap_start": rng.choice([-1, 25, 26, 50]),
                    "bitmap_base": rng.choice([26, 30, 1000]),
                    "num_bits": rng.choice([0, 32, 257, 0xFFFFFFFF]),
                    "bitmap_words": rng.choice([[], [0xFFFFFFFF]]),
                    "delay_ms": 10.0,
                })
                caps.append("S3.B1.gap_eviction_corrupt")
            elif k == "heartbeat":
                steps.append({
                    "kind": "heartbeat",
                    "first_sn": rng.choice([-1, 25, 100]),
                    "last_sn": rng.choice([24, 50, 0x7FFFFFFF]),
                    "flags": rng.choice([FLAG_ENDIAN_LE, FLAG_ENDIAN_LE | FLAG_FINAL, FLAG_ENDIAN_LE | FLAG_LIVELINESS]),
                    "delay_ms": 10.0,
                })
                caps.append("S3.B1.heartbeat_bounds")
            elif k == "heartbeat_frag":
                steps.append({
                    "kind": "heartbeat_frag",
                    "sn_delta": rng.choice([0, 1]),
                    "last_frag_num": rng.choice([0, 1, 0xFFFFFFFF]),
                    "delay_ms": 10.0,
                })
                caps.append("S3.B1.heartbeat_frag_mismatch")
            else:
                steps.append({"kind": "data_same_sn", "sn_delta": rng.choice([0, 1]), "delay_ms": 10.0})
                caps.append("S3.B4.frag_gap_history_consistency")

    chain = "s3.evo." + "+".join(s["kind"] for s in steps) + f".{history}_{depth}"
    return {
        "depth": 2,
        "operator_id": "s3.composed.depth2",
        "operator_chain": chain,
        "family": "S3.B1" if direction == "writer" else "S3.B4",
        "capabilities": sorted(set(caps)),
        "target_id": DELIVERY_CONTROL_SM_TARGET,
        "target_direction": direction,
        "rmw": rmw,
        "reliability": "reliable",
        "durability": "volatile",
        "history": history,
        "depth_qos": depth,
        "seed_count": 2,
        "seed_payload_bytes": 70000 if any(s["kind"] == "nack_frag" for s in steps) else 0,
        "seed": seed,
        "mutation_spec": {
            "operator_id": "s3.composed.depth2",
            "seq_offset": 25,
            "steps": steps,
        },
    }


def materialize_s3_packets(
    data_tpl: RtpsDataTemplate,
    ack_tpl: RtpsControlTemplate | None,
    hb_tpl: RtpsControlTemplate | None,
    mutation_spec: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Build concrete RTPS control/data UDP packets for S3_RTPS_DELIVERY_TEMPORAL."""
    op = str(mutation_spec["operator_id"])
    if op == "s3.composed.depth2":
        return _materialize_s3_composed(data_tpl, ack_tpl, hb_tpl, mutation_spec)

    base = data_tpl.writer_seq_num + int(mutation_spec.get("seq_offset", 25))
    hb_cnt = (hb_tpl.count if hb_tpl else 10) + 10
    ack_cnt = (ack_tpl.count if ack_tpl else 10) + 10
    ack_src = _pick_ack_source(data_tpl, ack_tpl)

    # --- S3.B1 Reader-targeted ---
    if op == "s3.b1.hb_first_gt_last":
        pkt = build_rtps_heartbeat_packet(data_tpl, first_sn=base + 100, last_sn=base + 50, count=hb_cnt, flags=FLAG_ENDIAN_LE)
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 0.0}]

    if op == "s3.b1.hb_negative_sn":
        pkt = build_rtps_heartbeat_packet(data_tpl, first_sn=-1, last_sn=0x7FFFFFFF, count=hb_cnt, flags=FLAG_ENDIAN_LE)
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 0.0}]

    if op == "s3.b1.hb_huge_64bit_gap":
        pkt = build_rtps_heartbeat_packet(
            data_tpl, first_sn=base + 1, last_sn=0x7FFFFFFF00000001, count=hb_cnt, flags=FLAG_ENDIAN_LE
        )
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 0.0}]

    if op == "s3.b1.hb_count_int32_wrap":
        p1 = build_rtps_heartbeat_packet(data_tpl, first_sn=base, last_sn=base + 10, count=0x7FFFFFFF, flags=FLAG_ENDIAN_LE)
        p2 = build_rtps_heartbeat_packet(data_tpl, first_sn=base, last_sn=base + 12, count=-0x80000000, flags=FLAG_ENDIAN_LE)
        p3 = build_rtps_heartbeat_packet(data_tpl, first_sn=base, last_sn=base + 14, count=0, flags=FLAG_ENDIAN_LE)
        return [
            {"bytes": p1, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 10.0},
            {"bytes": p2, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 10.0},
            {"bytes": p3, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 0.0},
        ]

    if op == "s3.b1.hb_nonfinal_storm":
        return [
            {
                "bytes": build_rtps_heartbeat_packet(
                    data_tpl, first_sn=base + 50, last_sn=base + 300, count=hb_cnt + i, flags=FLAG_ENDIAN_LE
                ),
                "dst": "reader",
                "submessage_kind": "HEARTBEAT",
                "delay_ms": 5.0,
            }
            for i in range(16)
        ]

    if op == "s3.b1.gap_negative_inverted":
        pkt = build_rtps_gap_packet(data_tpl, gap_start=-5, bitmap_base=-1, num_bits=256, bitmap_words=[0xFFFFFFFF] * 8)
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "GAP", "delay_ms": 0.0}]

    if op == "s3.b1.gap_numbits_257_truncated":
        pkt = build_rtps_gap_packet(data_tpl, gap_start=base + 30, bitmap_base=base + 31, num_bits=257, bitmap_words=[])
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "GAP", "delay_ms": 0.0}]

    if op == "s3.b1.gap_numbits_uint32_max":
        pkt = build_rtps_gap_packet(data_tpl, gap_start=base + 30, bitmap_base=base + 31, num_bits=0xFFFFFFFF, bitmap_words=[0xFFFFFFFF])
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "GAP", "delay_ms": 0.0}]

    if op == "s3.b1.gap_huge_future_range":
        pkt = build_rtps_gap_packet(data_tpl, gap_start=base + 50, bitmap_base=base + 1000000, num_bits=256, bitmap_words=[0xFFFFFFFF] * 8)
        return [{"bytes": pkt, "dst": "reader", "submessage_kind": "GAP", "delay_ms": 0.0}]

    if op == "s3.b1.hb_frag_zero_and_max":
        p1 = build_rtps_heartbeat_frag_packet(data_tpl, writer_sn=base + 30, last_fragment_num=0, count=hb_cnt)
        p2 = build_rtps_heartbeat_frag_packet(data_tpl, writer_sn=base + 30, last_fragment_num=0xFFFFFFFF, count=hb_cnt + 1)
        return [
            {"bytes": p1, "dst": "reader", "submessage_kind": "HEARTBEAT_FRAG", "delay_ms": 10.0},
            {"bytes": p2, "dst": "reader", "submessage_kind": "HEARTBEAT_FRAG", "delay_ms": 0.0},
        ]

    # --- S3.B1 Writer-targeted ---
    if op == "s3.b1.acknack_numbits_257_truncated":
        pkt = build_rtps_acknack_packet(ack_src, bitmap_base=1, num_bits=257, bitmap_words=[], count=ack_cnt)
        return [{"bytes": pkt, "dst": "writer", "submessage_kind": "ACKNACK", "delay_ms": 0.0}]

    if op == "s3.b1.acknack_numbits_uint32_max":
        pkt = build_rtps_acknack_packet(ack_src, bitmap_base=1, num_bits=0xFFFFFFFF, bitmap_words=[0xFFFFFFFF], count=ack_cnt)
        return [{"bytes": pkt, "dst": "writer", "submessage_kind": "ACKNACK", "delay_ms": 0.0}]

    if op == "s3.b1.acknack_negative_base":
        pkt = build_rtps_acknack_packet(ack_src, bitmap_base=-10, num_bits=256, bitmap_words=[0xFFFFFFFF] * 8, count=ack_cnt)
        return [{"bytes": pkt, "dst": "writer", "submessage_kind": "ACKNACK", "delay_ms": 0.0}]

    if op == "s3.b1.acknack_truncated_no_count":
        pkt = build_rtps_acknack_packet(ack_src, bitmap_base=1, num_bits=64, bitmap_words=[], count=ack_cnt, include_count=False)
        return [{"bytes": pkt, "dst": "writer", "submessage_kind": "ACKNACK", "delay_ms": 0.0}]

    if op == "s3.b1.acknack_retransmit_storm":
        return [
            {
                "bytes": build_rtps_acknack_packet(
                    ack_src, bitmap_base=1, num_bits=256, bitmap_words=[0xFFFFFFFF] * 8, count=ack_cnt + i, flags=FLAG_ENDIAN_LE
                ),
                "dst": "writer",
                "submessage_kind": "ACKNACK",
                "delay_ms": 15.0,
            }
            for i in range(8)
        ]

    if op == "s3.b1.nack_frag_numbits_uint32_max":
        pkt = build_rtps_nack_frag_packet(ack_src, writer_sn=1, bitmap_base=1, num_bits=0xFFFFFFFF, bitmap_words=[0xFFFFFFFF], count=ack_cnt)
        return [{"bytes": pkt, "dst": "writer", "submessage_kind": "NACK_FRAG", "delay_ms": 0.0}]

    if op == "s3.b1.nack_frag_base_zero_and_max":
        p1 = build_rtps_nack_frag_packet(ack_src, writer_sn=1, bitmap_base=0, num_bits=256, bitmap_words=[0xFFFFFFFF] * 8, count=ack_cnt)
        p2 = build_rtps_nack_frag_packet(ack_src, writer_sn=1, bitmap_base=0xFFFFFFFF, num_bits=256, bitmap_words=[0xFFFFFFFF] * 8, count=ack_cnt + 1)
        return [
            {"bytes": p1, "dst": "writer", "submessage_kind": "NACK_FRAG", "delay_ms": 10.0},
            {"bytes": p2, "dst": "writer", "submessage_kind": "NACK_FRAG", "delay_ms": 0.0},
        ]

    if op == "s3.b1.nack_frag_truncated_no_count":
        pkt = build_rtps_nack_frag_packet(ack_src, writer_sn=1, bitmap_base=1, num_bits=128, bitmap_words=[], count=ack_cnt, include_count=False)
        return [{"bytes": pkt, "dst": "writer", "submessage_kind": "NACK_FRAG", "delay_ms": 0.0}]

    # --- S3.B2 ---
    if op == "s3.b2.dup_ooo_invalid_info_ts":
        ts_inv = build_rtps_info_ts_submessage(invalid=True)
        ts_fut = build_rtps_info_ts_submessage(seconds=0x7FFFFFFF, fraction=0xFFFFFFFF)
        p_raw1 = build_rtps_data_packet(data_tpl, seq_num=base + 31, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=_cdr_string(b"S3_OOO_31"), keep_prefix_submessages=False)
        p_raw2 = build_rtps_data_packet(data_tpl, seq_num=base + 30, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=_cdr_string(b"S3_OOO_30"), keep_prefix_submessages=False)
        p1 = p_raw1[:20] + ts_inv + p_raw1[20:]
        p2 = p_raw2[:20] + ts_fut + p_raw2[20:]
        return [
            {"bytes": p1, "dst": "reader", "submessage_kind": "DATA", "delay_ms": 10.0},
            {"bytes": p2, "dst": "reader", "submessage_kind": "DATA", "delay_ms": 10.0},
            {"bytes": p2, "dst": "reader", "submessage_kind": "DATA", "delay_ms": 0.0},
        ]

    # --- S3.B3 ---
    if op == "s3.b3.heartbeat_liveliness_spoof":
        flags = FLAG_ENDIAN_LE | FLAG_FINAL | FLAG_LIVELINESS
        return [
            {
                "bytes": build_rtps_heartbeat_packet(
                    data_tpl, first_sn=0x7FFFFFFF, last_sn=-1, count=hb_cnt + i, flags=flags
                ),
                "dst": "reader",
                "submessage_kind": "HEARTBEAT",
                "delay_ms": 30.0,
            }
            for i in range(6)
        ]

    if op == "s3.b3.lifespan_extreme_info_ts":
        ts_past = build_rtps_info_ts_submessage(seconds=-1, fraction=0xFFFFFFFF)
        ts_fut = build_rtps_info_ts_submessage(seconds=0x7FFFFFFF, fraction=0xFFFFFFFF)
        p_raw1 = build_rtps_data_packet(data_tpl, seq_num=base + 30, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=_cdr_string(b"S3_LIFE_PAST"), keep_prefix_submessages=False)
        p_raw2 = build_rtps_data_packet(data_tpl, seq_num=base + 31, encapsulation_kind=ENCAP_CDR_LE, cdr_payload=_cdr_string(b"S3_LIFE_FUT"), keep_prefix_submessages=False)
        return [
            {"bytes": p_raw1[:20] + ts_past + p_raw1[20:], "dst": "reader", "submessage_kind": "DATA", "delay_ms": 15.0},
            {"bytes": p_raw2[:20] + ts_fut + p_raw2[20:], "dst": "reader", "submessage_kind": "DATA", "delay_ms": 0.0},
        ]

    # --- S3.B4 ---
    if op == "s3.b4.keep_last1_frag_then_gap":
        sn = base + 25
        f0 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 1000) + (b"G" * 24)
        p_frag = build_rtps_data_frag_packets(data_tpl, seq_num=sn, fragments=[f0], sample_size=1024, fragment_size=32, starting_nums=[1])[0]
        p_gap = build_rtps_gap_packet(data_tpl, gap_start=sn, bitmap_base=sn + 1, num_bits=0)
        p_hb = build_rtps_heartbeat_packet(data_tpl, first_sn=sn + 1, last_sn=sn + 1, count=hb_cnt, flags=FLAG_ENDIAN_LE)
        return [
            {"bytes": p_frag, "dst": "reader", "submessage_kind": "DATA_FRAG", "delay_ms": 15.0},
            {"bytes": p_gap, "dst": "reader", "submessage_kind": "GAP", "delay_ms": 15.0},
            {"bytes": p_hb, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 0.0},
        ]

    if op == "s3.b4.frag_gap_hb_multi_sn_evict":
        f0 = ENCAP_CDR_LE + b"\x00\x00" + struct.pack("<I", 500) + (b"M" * 24)
        out: list[dict[str, Any]] = []
        for d in range(5):
            sn = base + 20 + d
            pf = build_rtps_data_frag_packets(data_tpl, seq_num=sn, fragments=[f0], sample_size=512, fragment_size=32, starting_nums=[1])[0]
            out.append({"bytes": pf, "dst": "reader", "submessage_kind": "DATA_FRAG", "delay_ms": 8.0})
        p_gap = build_rtps_gap_packet(data_tpl, gap_start=base + 20, bitmap_base=base + 25, num_bits=0)
        p_hb = build_rtps_heartbeat_packet(data_tpl, first_sn=base + 25, last_sn=base + 25, count=hb_cnt, flags=FLAG_ENDIAN_LE)
        p_late_frag = build_rtps_data_frag_packets(data_tpl, seq_num=base + 21, fragments=[b"N" * 32], sample_size=512, fragment_size=32, starting_nums=[2])[0]
        out.extend([
            {"bytes": p_gap, "dst": "reader", "submessage_kind": "GAP", "delay_ms": 10.0},
            {"bytes": p_hb, "dst": "reader", "submessage_kind": "HEARTBEAT", "delay_ms": 10.0},
            {"bytes": p_late_frag, "dst": "reader", "submessage_kind": "DATA_FRAG", "delay_ms": 0.0},
        ])
        return out

    # Pure qos_temporal operators do not inject wire packets (return empty list if called offline)
    if op in (
        "s3.b2.late_joiner_transient_local",
        "s3.b3.deadline_missed_callback",
        "s3.b3.liveliness_manual_lease_expiry",
        "s3.b4.keep_last1_rapid_overwrite",
        "s3.b4.keep_all_backpressure_burst",
    ):
        return []

    raise ValueError(f"unsupported S3 operator: {op}")


class S3MutationProvider:
    """MutationProvider (`prepare`) mapping a Scenario to a concrete S3 delivery plan."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(getattr(scenario, "parameters", None) or {})
        operator_id = str(params["operator_id"])
        nonce = str(params.get("nonce", "s3case"))
        topic = str(params.get("topic", f"/r2f_s3_{nonce}"))

        if operator_id == "s3.composed.depth2":
            mspec = dict(params["mutation_spec"])
            mspec.setdefault("operator_id", "s3.composed.depth2")
            mspec.setdefault("seq_offset", int(params.get("seq_offset", 25)))
            return {
                "operator_id": "s3.composed.depth2",
                "operator_chain": str(params.get("operator_chain", "s3.composed.depth2")),
                "family": str(params.get("family", "S3.B1")),
                "capabilities": list(params.get("capabilities", [])),
                "target_id": str(getattr(scenario, "target_id", DELIVERY_CONTROL_SM_TARGET)),
                "target_direction": str(params.get("target_direction", "reader")),
                "reliability": str(params.get("reliability", "reliable")),
                "durability": str(params.get("durability", "volatile")),
                "history": str(params.get("history", "keep_last")),
                "depth": int(params.get("depth_qos", 16)),
                "seed_count": int(params.get("seed_count", 2)),
                "seed_payload_bytes": int(params.get("seed_payload_bytes", 0)),
                "expect_min_seeds": 1,
                "nonce": nonce,
                "topic": topic,
                "mutation_spec": mspec,
            }

        op = get_s3_operator(operator_id)
        mspec = dict(params.get("mutation_spec") or {})
        mspec.setdefault("operator_id", op.operator_id)
        mspec.setdefault("seq_offset", int(params.get("seq_offset", 25)))
        return {
            "operator_id": op.operator_id,
            "operator_chain": str(params.get("operator_chain", op.operator_id)),
            "family": op.family,
            "capabilities": list(op.capabilities),
            "target_id": op.target_id,
            "target_direction": op.target_direction,
            "reliability": str(params.get("reliability", op.reliability)),
            "durability": op.durability,
            "history": op.history,
            "depth": op.depth,
            "deadline_ms": op.deadline_ms,
            "lifespan_ms": op.lifespan_ms,
            "liveliness": op.liveliness,
            "liveliness_lease_ms": op.liveliness_lease_ms,
            "late_joiner_delay_sec": op.late_joiner_delay_sec,
            "seed_count": op.seed_count,
            "seed_payload_bytes": op.seed_payload_bytes,
            "pub_burst_count": op.pub_burst_count,
            "temporal_pause_sec": op.temporal_pause_sec,
            "expect_callback": op.expect_callback,
            "expect_min_seeds": op.expect_min_seeds,
            "allow_seq_collision": op.allow_seq_collision,
            "nonce": nonce,
            "topic": topic,
            "mutation_spec": mspec,
        }
