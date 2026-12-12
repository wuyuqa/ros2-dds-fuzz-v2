"""Fast offline unit tests for Issue 12: S5 fixes, FrontierBFSScheduler, domain buckets, & discovery curve."""

from __future__ import annotations

import importlib.util
import inspect
import json
from pathlib import Path

import pytest

from r2f.core.bfs_frontier import (
    BFS_STATE_SCHEMA,
    FrontierBFSScheduler,
    allocate_domain_in_bucket,
)
from r2f.core.pipeline_audit import DISCOVERY_CURVE_SCHEMA, build_discovery_curve
from r2f.modules.s5.mutators import (
    ENCAP_CDR2_LE,
    ENCAP_D_CDR2_LE,
    S5_OPERATORS,
    materialize_wire_packets,
)
from r2f.modules.s5.oracles import RULE_UNINIT_OR_CORRUPT, S5Oracle
from r2f.runtime.rtps_wire_carrier import RtpsDataTemplate, RtpsWireCarrier


pytestmark = pytest.mark.s8

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_frontier_bfs_priority_zero_duplicates_d2_to_d3_and_checkpoint():
    nodes = [
        ("op_a1", "F1"),
        ("op_a2", "F1"),
        ("op_b1", "F2"),
        ("op_c1", "F3"),
    ]
    rmws = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]
    sched = FrontierBFSScheduler(nodes, rmws, max_depth=3)

    # Mark op_c1 as Depth-1 anomaly frontier -> must appear in the very first Depth-2 candidate!
    sched.register_observation(depth=1, ops=["op_c1"], is_anomaly=True)
    first = sched.next_candidate()
    assert first is not None
    assert first.depth == 2
    assert "op_c1" in first.ops

    # Drain all remaining Depth-2 candidates (C(4,2) = 6 pairs x 2 RMWs = 12 total)
    seen_d2 = {first.chain_key}
    for _ in range(11):
        c = sched.next_candidate()
        assert c is not None
        assert c.depth == 2
        assert c.chain_key not in seen_d2
        seen_d2.add(c.chain_key)
    assert len(seen_d2) == 12

    # Register a Depth-2 frontier anomaly and verify promotion to Depth-3
    sched.register_observation(depth=2, ops=["op_c1", "op_b1"], is_anomaly=True)
    d3_first = sched.next_candidate()
    assert d3_first is not None
    assert d3_first.depth == 3
    assert len(d3_first.ops) == 3
    assert d3_first.ops[0] == "op_c1" and d3_first.ops[1] == "op_b1"

    # Checkpoint save & restore must never repeat any already-seen chain
    ckpt = sched.to_checkpoint()
    assert ckpt["schema"] == BFS_STATE_SCHEMA
    sched2 = FrontierBFSScheduler(nodes, rmws, max_depth=3)
    sched2.load_checkpoint(ckpt)
    d3_second = sched2.next_candidate()
    assert d3_second is not None
    assert d3_second.depth == 3
    assert d3_second.chain_key != d3_first.chain_key


def test_disjoint_domain_buckets_for_7_parallel_workers():
    seen_sets = []
    for idx in range(7):
        base = 100 + idx * 18
        doms = {allocate_domain_in_bucket(base, step, pool_size=18) for step in range(200)}
        assert min(doms) >= 100 and max(doms) <= 229
        assert len(doms) == 18
        seen_sets.append(doms)
    # Pairwise strictly disjoint across all 7 modules
    for i in range(7):
        for j in range(i + 1, 7):
            assert seen_sets[i].isdisjoint(seen_sets[j])


def test_s5_fixes_cyclone_same_sn_benign_new_b1_ops_and_turbo_reliability():
    oracle = S5Oracle()

    # 1. Cyclone clean DATA replacement on b5.frag_data_and_frag_same_sn -> pass
    benign_facts = {
        "operator_id": "b5.frag_data_and_frag_same_sn",
        "operator_chain": "b5.frag_data_and_frag_same_sn",
        "family": "S5.B5",
        "rmw": "rmw_cyclonedds_cpp",
        "msg_type": "String",
        "expect_invalid": True,
        "preconditions": {"passed": True},
        "injection_performed": True,
        "seed_received_count": 1,
        "corrupt_delivery_count": 0,
        "bound_violation_count": 0,
        "health_probe_passed": True,
        "subscriber_timed_out": False,
        "injected_delivery_count": 1,
        "injected_deliveries": [
            {"value": "COLLIDE_DATA_SAME_SN", "bound_violated": False, "repr": "'COLLIDE_DATA_SAME_SN'"}
        ],
    }
    v_benign = oracle.evaluate(None, benign_facts)
    assert v_benign["verdict"] == "pass"
    assert v_benign["candidate_eligible"] is False
    assert v_benign["expected_protocol_behavior"] == "valid_data_replaces_incomplete_frag"

    # 2. Fast DDS corrupt/uninit leak on b5.frag_data_and_frag_same_sn (S5-VULN-4) -> MUST remain anomaly!
    fast_facts = {
        **benign_facts,
        "rmw": "rmw_fastrtps_cpp",
        "corrupt_delivery_count": 1,
        "health_probe_passed": False,
        "subscriber_timed_out": True,
        "corrupt_deliveries": [{"value": "EEEEEEEEEEEEEEEEEEEEEEEE\x02", "repr": "'EEEEEEEE...\\x02'"}],
        "injected_deliveries": [{"value": "EEEEEEEEEEEEEEEEEEEEEEEE\x02", "bound_violated": False}],
    }
    v_fast = oracle.evaluate(None, fast_facts)
    assert v_fast["verdict"] == "anomaly"
    assert v_fast["candidate_eligible"] is True
    assert v_fast["rule_id"] == RULE_UNINIT_OR_CORRUPT

    # 3. New S5.B1 operators materialize exact XCDR2 / D_CDR2 headers
    assert "b1.encap_xcdr2_uint8array" in S5_OPERATORS
    assert "b1.encap_dcdr2_fieldtype_corrupt" in S5_OPERATORS
    tpl = RtpsDataTemplate(
        raw_packet=b"RTPS" + b"\x02\x03\x01\x0f" + (b"\x01" * 12),
        src_port=17410,
        dst_port=17411,
        header=b"RTPS\x02\x03\x01\x0f" + (b"\x01" * 12),
        prefix_submessages=b"",
        data_offset=20,
        data_flags=0x05,
        extra_flags=0,
        octets_to_inline_qos=16,
        reader_entity_id=b"\x00\x00\x01\x04",
        writer_entity_id=b"\x00\x00\x01\x02",
        writer_seq_num=1,
        inline_qos=b"",
        encapsulation_kind=b"\x00\x01",
        encapsulation_options=b"\x00\x00",
        cdr_payload=b"\x04\x00\x00\x00\x11\x22\x33\x44",
    )
    pkts1 = materialize_wire_packets(tpl, {"operator_id": "b1.encap_xcdr2_uint8array", "seq_offset": 1})
    pkts2 = materialize_wire_packets(tpl, {"operator_id": "b1.encap_dcdr2_fieldtype_corrupt", "seq_offset": 1})
    assert ENCAP_CDR2_LE in pkts1[0]["bytes"]
    assert ENCAP_D_CDR2_LE in pkts2[0]["bytes"]

    # 4. apply_batch_turbo exposes reliability parameter defaulting to "reliable"
    sig = inspect.signature(RtpsWireCarrier.apply_batch_turbo)
    assert "reliability" in sig.parameters
    assert sig.parameters["reliability"].default == "reliable"


def test_time_budget_workers_plan_and_discovery_curve(tmp_path: Path):
    run_mod = _load_script_module("run_fuzz_campaign_i12", REPO_ROOT / "scripts" / "run_fuzz_campaign.py")
    out_dir = tmp_path / "plan_parallel"
    rc = run_mod.main([
        "--exploratory-profile",
        str(REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-7mod-suite.json"),
        "--cycle-id",
        "issue12_plan_check",
        "--output-root",
        str(out_dir),
        "--time-budget",
        "3600",
        "--workers",
        "3",
    ])
    assert rc == 0
    journal = json.loads((out_dir / "campaign-journal.json").read_text(encoding="utf-8"))
    assert journal["time_budget_mode"] is True
    assert journal["workers"] == 3
    assert Path(journal["discovery_curve_path"]).is_file()
    buckets = journal["domain_buckets"]
    assert len(buckets) == 7
    ranges = [(b["start"], b["end"]) for b in buckets.values()]
    ranges.sort()
    for a, b in zip(ranges, ranges[1:]):
        assert a[1] < b[0]

    # Synthetic timed discovery curve across D1/D2/D3
    m_dir = tmp_path / "mod_s8"
    m_dir.mkdir()
    (m_dir / "report.json").write_text(
        json.dumps({
            "elapsed_sec": 30.0,
            "results": [
                {
                    "case_index": 0,
                    "depth": 1,
                    "rmw": "rmw_fastrtps_cpp",
                    "operator_chain": "op1",
                    "campaign_elapsed_sec": 5.0,
                    "verdict": {
                        "verdict": "anomaly",
                        "candidate_eligible": True,
                        "rule_id": "lifecycle.api_contract_or_error_state_corrupt",
                        "failure_bucket": "info_ts_sample_info_overflow:positive_2038_overflow_to_negative",
                    },
                },
                {
                    "case_index": 1,
                    "depth": 3,
                    "rmw": "rmw_cyclonedds_cpp",
                    "operator_chain": "op1+op2+op3",
                    "campaign_elapsed_sec": 22.5,
                    "verdict": {
                        "verdict": "anomaly",
                        "candidate_eligible": True,
                        "rule_id": "lifecycle.api_contract_or_error_state_corrupt",
                        "failure_bucket": "info_ts_time_infinite_valid_data_dropped",
                    },
                },
            ],
        }),
        encoding="utf-8",
    )
    curve = build_discovery_curve(
        [{"module_id": "s8", "output_dir": str(m_dir)}],
        execute=True,
        wall_elapsed_sec=30.0,
        parallel_workers=1,
    )
    assert curve["schema"] == DISCOVERY_CURVE_SCHEMA
    assert curve["total_deduplicated_root_causes"] == 2
    assert curve["by_depth_first_discovery"] == {"d1": 1, "d2": 0, "d3_plus": 1}
    assert curve["time_to_first_rc_sec"] == 5.0
    assert curve["time_to_last_rc_sec"] == 22.5


@pytest.mark.s3
def test_s3_oracle_denoises_target_direction_both_unauth_window_advance():
    from r2f.modules.s3.oracles import S3Oracle

    oracle = S3Oracle()
    base_facts = {
        "operator_id": "s3.bfs.heartbeat_wrap+acknack_bounds",
        "operator_chain": "s3.bfs.heartbeat_wrap+acknack_bounds",
        "family": "S3.B1",
        "rmw": "rmw_cyclonedds_cpp",
        "target_direction": "both",
        "preconditions": {"passed": True},
        "injected_submessage_kinds": ["ACKNACK", "HEARTBEAT"],
        "health_probe_passed": False,
        "health_received_count": 0,
        "pub_timed_out": False,
        "sub_timed_out": False,
        "pub_cpu_delta_ticks": 0,
        "sub_cpu_delta_ticks": 1,
        "pub_dds_error_detected": False,
        "sub_dds_error_detected": False,
        "liveliness_not_alive_callback_count": 0,
    }
    # Pure unauthenticated window advance with zero objective fault signals -> pass
    v_clean = oracle.evaluate(None, dict(base_facts))
    assert v_clean["verdict"] == "pass"
    assert v_clean["candidate_eligible"] is False
    assert v_clean["expected_protocol_behavior"] == "unauthenticated_rtps_window_advance"

    # Real DDS error log or timeout or crash on target_direction="both" -> STILL anomaly
    v_err = oracle.evaluate(None, {**base_facts, "sub_dds_error_detected": True})
    assert v_err["verdict"] == "anomaly"
    assert v_err["candidate_eligible"] is True

    v_crash = oracle.evaluate(None, {**base_facts, "pub_signal_crash": True, "pub_signal": "SIGABRT"})
    assert v_crash["verdict"] == "anomaly"
    assert v_crash["rule_id"] == "delivery.endpoint_signal_crash"


@pytest.mark.s5
def test_s5_composed_expect_invalid_excludes_valid_cdr_flip_or_tamper():
    import random
    from r2f.modules.s5.mutators import FLAG_KEY_PRESENT, generate_evolved_case

    # Find a deterministic RNG seed where default data_flags (no FLAG_KEY_PRESENT) is chosen
    sc_flip = None
    for s in range(32):
        cand = generate_evolved_case(
            random.Random(s),
            evolution_index=0,
            rmws=["rmw_fastrtps_cpp"],
            msg_type_override="ParameterDescriptor",
            rmw_override="rmw_fastrtps_cpp",
            bfs_ops=["l3:flip_bytes"],
        )
        l2 = cand["mutation_spec"]["layer2"]
        if not (int(l2.get("data_flags", 0)) & FLAG_KEY_PRESENT):
            sc_flip = cand
            break
    assert sc_flip is not None
    assert sc_flip["expect_invalid"] is False

    # Pure u32 overwrite on clean data_frag_split with valid CDR_LE -> expect_invalid=False
    sc_split_u32 = generate_evolved_case(
        random.Random(7),
        evolution_index=1,
        rmws=["rmw_fastrtps_cpp"],
        msg_type_override="ParameterEvent",
        rmw_override="rmw_fastrtps_cpp",
        bfs_ops=["l2:data_frag_split", "l3:tamper_u32"],
    )
    assert sc_split_u32["expect_invalid"] is False

    # Encapsulation mismatch, truncation, DHEADER, or malformed fragmentation -> expect_invalid=True
    for ops in (
        ["l3:flip_bytes", "encap:0000"],
        ["l3:flip_bytes", "encap:0009"],
        ["l3:truncate"],
        ["l3:prepend_dheader"],
        ["l2:data_frag_conflict"],
        ["l2:data_frag_burst"],
        ["l2:data_frag_ooo_gap"],
    ):
        sc = generate_evolved_case(
            random.Random(7),
            evolution_index=2,
            rmws=["rmw_cyclonedds_cpp"],
            msg_type_override="UInt8MultiArray",
            rmw_override="rmw_cyclonedds_cpp",
            bfs_ops=ops,
        )
        assert sc["expect_invalid"] is True, f"expected expect_invalid=True for {ops}"


@pytest.mark.s8
def test_unified_suite_equal_time_allocation_and_lpt_bins():
    import importlib.util
    import math

    suite_path = REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-7mod-suite.json"
    suite = json.loads(suite_path.read_text(encoding="utf-8"))
    mods = suite["modules"]
    # Unbiased default suite must not hardcode per-module time_weight overrides
    assert all("time_weight" not in m for m in mods)

    spec = importlib.util.spec_from_file_location("run_fuzz_campaign", REPO_ROOT / "scripts" / "run_fuzz_campaign.py")
    drv = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(drv)

    wall_sec = 3600.0
    workers = 3
    waves = math.ceil(len(mods) / float(workers))
    equal_alloc = wall_sec / float(waves)
    jobs = [{"idx": idx, "mid": m["module_id"], "mod_max_sec": equal_alloc} for idx, m in enumerate(mods)]

    bins = drv.plan_parallel_worker_bins(jobs, workers=workers)
    assert len(bins) == 3
    # Every module receives identical runtime (1200s = 20m) and zero worker exceeds wall_sec
    assert all(j["mod_max_sec"] == pytest.approx(1200.0) for b in bins for j in b)
    assert all(sum(j["mod_max_sec"] for j in b) <= wall_sec + 1e-6 for b in bins)
    assert sorted(len(b) for b in bins) == [2, 2, 3]

