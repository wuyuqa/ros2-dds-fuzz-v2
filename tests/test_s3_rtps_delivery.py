"""Fast offline unit tests for S3_RTPS_DELIVERY_TEMPORAL (marked s3; < 5s)."""

from __future__ import annotations

import hashlib
import json
import random
import struct
from pathlib import Path

import pytest

from r2f.core.registry import Registry
from r2f.core.taxonomy import compute_taxonomy_coverage
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s3 import (
    DELIVERY_CONTROL_SM_TARGET,
    DELIVERY_TEMPORAL_QOS_TARGET,
    RULE_CROSS_RMW_DIFF,
    RULE_ENDPOINT_CRASH,
    RULE_ENDPOINT_HANG,
    RULE_RESOURCE_SPIKE,
    RULE_RETRANSMIT_STORM,
    RULE_TEMPORAL_CALLBACK,
    RULE_VISIBILITY_VIOLATION,
    S3FactProducer,
    S3Oracle,
    S3_OPERATORS,
    audit_s3_replay,
    evaluate_s3_cross_rmw_differential,
    generate_s3_evolved_case,
    is_s3_profile,
    materialize_s3_packets,
    register as register_s3,
    replay_s3_capsule,
    run_s3_cycle,
)
from r2f.modules.s5.module import register as register_s5
from r2f.runtime.rtps_wire_carrier import (
    ENCAP_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    SUBMSG_ACKNACK,
    SUBMSG_DATA,
    SUBMSG_GAP,
    SUBMSG_HEARTBEAT,
    SUBMSG_HEARTBEAT_FRAG,
    SUBMSG_INFO_TS,
    SUBMSG_NACK_FRAG,
    build_rtps_acknack_packet,
    build_rtps_gap_packet,
    build_rtps_heartbeat_frag_packet,
    build_rtps_heartbeat_packet,
    build_rtps_info_ts_submessage,
    build_rtps_nack_frag_packet,
    classify_rtps_submessages,
    parse_rtps_control_packet,
    parse_rtps_data_packet,
)

pytestmark = pytest.mark.s3


def _synthetic_data_tpl(seq_num: int = 2):
    header = b"RTPS\x02\x03\x01\x0f" + b"\x22" * 12
    cdr = struct.pack("<I", 12) + b"SEED_S3_000\x00"
    body = (
        struct.pack("<HH", 0, 16)
        + b"\x00\x00\x13\x04"
        + b"\x00\x00\x13\x03"
        + struct.pack("<iI", 0, seq_num)
        + ENCAP_CDR_LE
        + b"\x00\x00"
        + cdr
    )
    sm = struct.pack("<BBH", SUBMSG_DATA, FLAG_ENDIAN_LE | FLAG_DATA_PRESENT, len(body)) + body
    tpl = parse_rtps_data_packet(header + sm, src_port=41000, dst_port=51000)
    assert tpl is not None
    return tpl


def test_rtps_control_builders_and_parsers_roundtrip():
    tpl = _synthetic_data_tpl(seq_num=2)

    hb = build_rtps_heartbeat_packet(tpl, first_sn=1, last_sn=5, count=7)
    assert classify_rtps_submessages(hb) == [SUBMSG_HEARTBEAT]
    hb_parsed = parse_rtps_control_packet(hb, src_port=41000, dst_port=51000)
    assert hb_parsed is not None
    assert (hb_parsed.first_sn, hb_parsed.last_sn, hb_parsed.count) == (1, 5, 7)

    ack = build_rtps_acknack_packet(tpl, bitmap_base=1, num_bits=32, bitmap_words=[0x80000000], count=3)
    assert classify_rtps_submessages(ack) == [SUBMSG_ACKNACK]
    ack_parsed = parse_rtps_control_packet(ack, src_port=51000, dst_port=41000)
    assert ack_parsed is not None
    assert (ack_parsed.bitmap_base, ack_parsed.num_bits, ack_parsed.count) == (1, 32, 3)

    gap = build_rtps_gap_packet(tpl, gap_start=10, bitmap_base=12, num_bits=32, bitmap_words=[0xFFFFFFFF])
    assert classify_rtps_submessages(gap) == [SUBMSG_GAP]

    nf = build_rtps_nack_frag_packet(tpl, writer_sn=1, bitmap_base=1, num_bits=32, bitmap_words=[0xFFFFFFFF], count=4)
    assert classify_rtps_submessages(nf) == [SUBMSG_NACK_FRAG]

    hbf = build_rtps_heartbeat_frag_packet(tpl, writer_sn=1, last_fragment_num=8, count=9)
    assert classify_rtps_submessages(hbf) == [SUBMSG_HEARTBEAT_FRAG]

    ts_sm = build_rtps_info_ts_submessage(seconds=1700000000, fraction=1234)
    assert ts_sm[0] == SUBMSG_INFO_TS


def test_all_s3_operators_and_depth2_evolution_materialize_and_cover_100_pct():
    tpl = _synthetic_data_tpl(seq_num=2)
    ack_pkt = build_rtps_acknack_packet(tpl, bitmap_base=1, num_bits=32, bitmap_words=[0], count=1)
    ack_tpl = parse_rtps_control_packet(ack_pkt, src_port=51000, dst_port=41000)
    hb_pkt = build_rtps_heartbeat_packet(tpl, first_sn=1, last_sn=2, count=1)
    hb_tpl = parse_rtps_control_packet(hb_pkt, src_port=41000, dst_port=51000)

    families = {op.family for op in S3_OPERATORS.values()}
    assert families == {"S3.B1", "S3.B2", "S3.B3", "S3.B4"}

    for op_id, op in S3_OPERATORS.items():
        pkts = materialize_s3_packets(tpl, ack_tpl, hb_tpl, {"operator_id": op_id})
        if op.target_direction == "qos_temporal":
            assert pkts == []
        else:
            assert len(pkts) >= 1
            assert pkts[0]["bytes"].startswith(b"RTPS")

    all_caps = {c for op in S3_OPERATORS.values() for c in op.capabilities}
    cov = compute_taxonomy_coverage("s3", all_caps, scope="s3_depth1")
    assert cov["meets_85_pct_goal"] is True
    assert cov["capability_coverage_pct"] == 100.0
    assert cov["weighted_coverage_pct"] == 100.0

    rng = random.Random(99)
    for i in range(20):
        evo = generate_s3_evolved_case(rng, evolution_index=i, rmws=["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
        pkts = materialize_s3_packets(tpl, ack_tpl, hb_tpl, evo["mutation_spec"])
        assert len(pkts) >= 2
        assert all(p["bytes"].startswith(b"RTPS") for p in pkts)


def test_s3_registers_alongside_s1_and_s5_in_shared_registry():
    reg = Registry()
    register_s1(reg)
    register_s3(reg)
    register_s5(reg)
    assert {"s1", "s3", "s5"}.issubset(reg.modules.keys())
    assert DELIVERY_CONTROL_SM_TARGET in reg.targets
    assert DELIVERY_TEMPORAL_QOS_TARGET in reg.targets
    lineage = reg.get_rule_lineage(DELIVERY_CONTROL_SM_TARGET, RULE_RETRANSMIT_STORM)
    assert lineage["module_id"] == "s3"


def test_s3_oracle_all_rules_and_precondition_gating():
    prod = S3FactProducer()
    oracle = S3Oracle()

    def _raw(**over):
        rec = {
            "target_id": DELIVERY_CONTROL_SM_TARGET,
            "operator_id": "s3.b1.acknack_retransmit_storm",
            "family": "S3.B1",
            "rmw": "rmw_fastrtps_cpp",
            "nonce": "n1",
            "target_direction": "writer",
            "data_template_captured": True,
            "ack_template_captured": True,
            "injected_packets": [{"index": 0, "raw_sha256": "aaa"}],
            "wire_traffic": {"total_packets": 5, "sut_response_packets": 4},
            "rx_events": [
                {"event": "rx", "phase": "seed", "value": "SEED_n1_0"},
                {"event": "rx", "phase": "health_window", "value": "HEALTH_n1_0"},
            ],
            "sub_qos_events": [],
            "pub_qos_events": [],
            "sub_proc_metrics": {"rss_delta_kb": 0, "fd_delta": 0},
            "pub_proc_metrics": {"rss_delta_kb": 0, "fd_delta": 0},
            "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            "publisher_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            "seed_info": {"seed_count": 2},
        }
        rec.update(over)
        return rec

    assert oracle.evaluate(None, prod.produce(_raw()))["verdict"] == "pass"

    # 1. Publisher crash
    v_cr = oracle.evaluate(None, prod.produce(_raw(publisher_exit={"returncode": -11, "signal_name": "SIGSEGV", "timed_out": False})))
    assert v_cr["rule_id"] == RULE_ENDPOINT_CRASH

    # 2. Hang / teardown deadlock
    v_hang = oracle.evaluate(None, prod.produce(_raw(subscriber_exit={"returncode": -9, "signal_name": "SIGKILL", "timed_out": True})))
    assert v_hang["rule_id"] == RULE_ENDPOINT_HANG

    # 3. Retransmit storm (>50x & >=120 pkts)
    v_storm = oracle.evaluate(None, prod.produce(_raw(wire_traffic={"total_packets": 201, "sut_response_packets": 200})))
    assert v_storm["rule_id"] == RULE_RETRANSMIT_STORM

    # 4. Publisher RSS spike
    v_rss = oracle.evaluate(None, prod.produce(_raw(pub_proc_metrics={"rss_delta_kb": 90000, "fd_delta": 0})))
    assert v_rss["rule_id"] == RULE_RESOURCE_SPIKE

    # 5. Late-joiner visibility shortfall
    v_vis = oracle.evaluate(
        None,
        prod.produce(_raw(target_direction="qos_temporal", expect_min_seeds=4, injected_packets=[])),
    )
    assert v_vis["rule_id"] == RULE_VISIBILITY_VIOLATION

    # 6. Temporal callback missing
    v_cb = oracle.evaluate(
        None,
        prod.produce(_raw(target_direction="qos_temporal", expect_callback="deadline", injected_packets=[])),
    )
    assert v_cb["rule_id"] == RULE_TEMPORAL_CALLBACK

    # 7. Precondition failed -> inconclusive
    v_inc = oracle.evaluate(None, prod.produce(_raw(data_template_captured=False, injected_packets=[])))
    assert v_inc["verdict"] == "inconclusive"
    assert v_inc["candidate_eligible"] is False

    # 8. Expected unauthenticated HEARTBEAT/GAP window advance -> pass (not false-positive hang)
    v_unauth = oracle.evaluate(
        None,
        prod.produce(
            _raw(
                target_direction="reader",
                operator_id="s3.b1.hb_count_int32_wrap",
                injected_packets=[{"index": 0, "submessage_kind": "HEARTBEAT", "raw_sha256": "bbb"}],
                rx_events=[{"event": "rx", "phase": "seed", "value": "SEED_n1_0"}],
                sub_qos_events=[{"kind": "message_lost", "total_count": 24}],
                sub_proc_metrics={"rss_delta_kb": 0, "fd_delta": 0, "cpu_delta_ticks": 1},
            )
        ),
    )
    assert v_unauth["verdict"] == "pass"
    assert v_unauth["candidate_eligible"] is False
    assert v_unauth["expected_protocol_behavior"] == "unauthenticated_rtps_window_advance"

    # 9. Genuine inverted-HEARTBEAT Cyclone DDS bug (stderr error + not_alive flap) -> anomaly
    v_cyclone_bug = oracle.evaluate(
        None,
        prod.produce(
            _raw(
                target_direction="reader",
                rmw="rmw_cyclonedds_cpp",
                operator_id="s3.b3.heartbeat_liveliness_spoof",
                injected_packets=[{"index": 0, "submessage_kind": "HEARTBEAT", "raw_sha256": "ccc"}],
                rx_events=[{"event": "rx", "phase": "seed", "value": "SEED_n1_0"}],
                sub_qos_events=[{"kind": "liveliness_changed", "alive_count": 0, "not_alive_count": 1}],
                subscriber_exit={
                    "returncode": 0,
                    "signal_name": None,
                    "timed_out": False,
                    "stderr_tail": "tev: nn_reorder_nackmap: incorrect max sequence number supplied (maxseq 18446744073709551615)",
                },
                sub_proc_metrics={"rss_delta_kb": 0, "fd_delta": 0, "cpu_delta_ticks": 2},
            )
        ),
    )
    assert v_cyclone_bug["verdict"] == "anomaly"
    assert v_cyclone_bug["rule_id"] == RULE_ENDPOINT_HANG

    # 10. Genuine Fast DDS DATA_FRAG+GAP CPU spinlock + hang -> anomaly
    v_spin = oracle.evaluate(
        None,
        prod.produce(
            _raw(
                target_direction="reader",
                operator_id="s3.b4.frag_gap_hb_multi_sn_evict",
                injected_packets=[{"index": 0, "submessage_kind": "GAP", "raw_sha256": "ddd"}],
                rx_events=[{"event": "rx", "phase": "seed", "value": "SEED_n1_0"}],
                subscriber_exit={"returncode": -9, "signal_name": "SIGKILL", "timed_out": True},
                sub_proc_metrics={"rss_delta_kb": 0, "fd_delta": 0, "cpu_delta_ticks": 57},
            )
        ),
    )
    assert v_spin["verdict"] == "anomaly"
    assert v_spin["rule_id"] == RULE_ENDPOINT_HANG


def test_s3_cycle_auto_control_denoise_resume_and_replay(tmp_path: Path):
    profile = json.loads(
        (Path(__file__).resolve().parents[1] / "config/s3_fuzz/profiles/s3-rtps-delivery-long.json").read_text()
    )
    assert is_s3_profile(profile)

    plan_rep = run_s3_cycle(tmp_path / "plan", profile=profile, cycle_id="p", run_id="r", execute=False)
    assert plan_rep["taxonomy_coverage"]["meets_85_pct_goal"] is True

    class _StubS3Carrier:
        def accepts(self, sc):
            return sc.target_id.startswith("delivery.")

        def apply(self, sc, prepared, *, execution):
            out = Path(execution["output_dir"])
            out.mkdir(parents=True, exist_ok=True)
            nonce = prepared["nonce"]
            # Simulate a RELIABLE collision that disappears at seq_offset=80 (control check!)
            is_ctrl = int(prepared["mutation_spec"].get("seq_offset", 25)) >= 80
            rx = [{"event": "rx", "phase": "seed", "value": f"SEED_{nonce}_0"}]
            if is_ctrl:
                rx.append({"event": "rx", "phase": "health_window", "value": f"HEALTH_{nonce}_0"})
            raw = {
                "schema": "r2f.s3-delivery-raw/v1",
                "target_id": sc.target_id,
                "operator_id": prepared["operator_id"],
                "operator_chain": prepared["operator_chain"],
                "family": prepared["family"],
                "capabilities": prepared["capabilities"],
                "rmw": execution["rmw"],
                "domain_id": execution["domain_id"],
                "nonce": nonce,
                "target_direction": prepared["target_direction"],
                "data_template_captured": True,
                "ack_template_captured": True,
                "injected_packets": [{"index": 0, "raw_hex": "aabb", "raw_sha256": "1122"}],
                "wire_traffic": {"total_packets": 4, "sut_response_packets": 3},
                "rx_events": rx,
                "sub_qos_events": [],
                "pub_qos_events": [],
                "sub_proc_metrics": {"rss_delta_kb": 0, "fd_delta": 0},
                "pub_proc_metrics": {"rss_delta_kb": 0, "fd_delta": 0},
                "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
                "publisher_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
                "seed_info": {"seed_count": 2},
            }
            rp = out / "raw.jsonl"
            rb = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
            rp.write_bytes(rb)
            return {"raw_path": str(rp), "raw_sha256": hashlib.sha256(rb).hexdigest(), "raw": raw}

    mini = {
        **profile,
        "operators": ["s3.b1.hb_first_gt_last"],
        "rmws": ["rmw_fastrtps_cpp"],
        "continuous_evolution": True,
        "auto_control_check": True,
        "budget": {"max_inputs": 2},
    }
    rep = run_s3_cycle(
        tmp_path / "exec",
        profile=mini,
        cycle_id="s3t",
        run_id="r1",
        execute=True,
        domain_id=150,
        seed=5,
        carrier=_StubS3Carrier(),
    )
    # Auto-control check detected collision disappeared at seq_offset=80 -> downgraded to provisional!
    assert rep["budget"]["depth1_executed"] == 1
    assert rep["budget"]["depth2_executed"] == 1
    assert rep["formal_root_cause_count"] == 0
    assert rep["provisional_count"] >= 1
    assert rep["results"][0]["isolation_control"]["classification"] == "reliable_seq_collision_only"

    # Replay & verify capsule
    cap = Path(rep["results"][0]["capsule_path"])
    rres = replay_s3_capsule(cap, output_dir=tmp_path / "replay", domain_id=195, carrier=_StubS3Carrier())
    assert rres["status"] == "pass"
    audit = audit_s3_replay(Path(rres["report_path"]))
    assert audit["valid"] is True
