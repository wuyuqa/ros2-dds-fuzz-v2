"""Fast offline unit tests for S2_QOS_POLICY_HISTORY_RESOURCE and 7-module (189/196) unified suite (< 5s)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct

import pytest

from r2f.core.registry import Registry
from r2f.core.taxonomy import (
    ACTIVE_IMPLEMENTED_MODULES,
    ALL_DDS_THREE_L2_BUG_COUNTS,
    OUT_OF_SCOPE_MODULES,
    compute_global_taxonomy_rollup,
    compute_taxonomy_coverage,
    list_capabilities,
)
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s2.facts import S2FactProducer
from r2f.modules.s2.module import register as register_s2
from r2f.modules.s2.mutators import S2_OPERATORS, generate_s2_evolved_case
from r2f.modules.s2.oracles import (
    RULE_QOS_CRASH,
    RULE_QOS_HISTORY_RETENTION,
    RULE_QOS_INCONSISTENT_LIMITS,
    RULE_QOS_INSTANCE_OOM_LEAK,
    RULE_QOS_OWNERSHIP_STRENGTH,
    RULE_QOS_RXO_PARTITION,
    S2Oracle,
    evaluate_s2_cross_rmw_differential,
)
from r2f.modules.s2.runner import (
    audit_s2_replay,
    build_s2_plan,
    replay_s2_capsule,
    run_s2_cycle,
)
from r2f.modules.s3.module import register as register_s3
from r2f.modules.s4.module import register as register_s4
from r2f.modules.s5.module import register as register_s5
from r2f.modules.s6.module import register as register_s6
from r2f.modules.s8.module import register as register_s8
from r2f.runtime.qos_resource_carrier import (
    encode_cft_property_pid,
    encode_destination_order_pid,
    encode_durability_service_pid,
    encode_history_pid,
    encode_ownership_pid,
    encode_ownership_strength_pid,
    encode_partition_pid,
    encode_presentation_pid,
    encode_resource_limits_pid,
)

pytestmark = pytest.mark.s2
REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeS2Carrier:
    carrier_id = "qos_resource_loopback"

    def __init__(self, handler=None):
        self._handler = handler

    def accepts(self, scenario) -> bool:
        return scenario.carrier == self.carrier_id

    def apply(self, scenario, prepared, *, execution):
        out_dir = Path(execution["output_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        if self._handler is not None:
            raw = self._handler(scenario, prepared, execution)
        else:
            q_mode = (prepared.get("mutation_spec") or {}).get("qos_mode", "standard_sedp_rxo_and_key_flood")
            raw = {
                "rmw": execution["rmw"],
                "peer_rmw": execution.get("peer_rmw") or execution["rmw"],
                "domain_id": execution["domain_id"],
                "qos_mode": q_mode,
                "target_ready": True,
                "seed_ready": True,
                "stimulus_applied": True,
                "templates_captured": True,
                "wire_packet_count": 3,
                "wire_receipts": [{"kind": "SEDP_RXO_READER", "dst_port": 7410, "len": 140, "sha256": "ef" * 32}],
                "peer_errors": [],
                "target_rc": 0,
                "target_signal": None,
                "target_timed_out": False,
                "target_summary": {
                    "base_rx": ["SEED_0", "HEALTH_0", "HEALTH_1"],
                    "test_rx": ["TL_13", "TL_14", "TL_15", "TL_16", "TL_17"],
                    "test_rx_count": 5,
                    "out_published": 24,
                    "sub_matched": [],
                    "pub_matched": [],
                    "sub_incompat_qos": [[1, 1]],
                    "pub_incompat_qos": [[1, 1]],
                    "unhandled_errors": [],
                    "graph_snapshot": {"topic_count": 5, "test_pubs": 0, "graph_errors": []},
                },
                "qos_observations": {
                    "rxo_reader_out_samples": 0,
                    "exact_tail_matched": True,
                    "received_count": 28,
                    "inconsistent_qos_rejected_cleanly": True,
                    "declared_tl_depth": 12,
                    "actual_tl_retained_count": 12,
                },
                "proc_pre": {"VmRSS": 46000, "VmSize": 270000, "fd_count": 88},
                "proc_peak": {"VmRSS": 47000, "VmSize": 271000, "fd_count": 90},
            }
        raw_path = out_dir / "s2_qos_raw.json"
        raw_bytes = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "carrier_id": self.carrier_id,
            "raw_path": str(raw_path),
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "raw": raw,
        }


def test_s2_registry_coexistence_9375_taxonomy_and_7mod_189_rollup():
    reg = Registry()
    register_s1(reg)
    s2_mod = register_s2(reg)
    register_s3(reg)
    register_s4(reg)
    register_s5(reg)
    register_s6(reg)
    register_s8(reg)
    assert s2_mod.id == "s2"
    assert set(ACTIVE_IMPLEMENTED_MODULES) == {"s1", "s2", "s3", "s4", "s5", "s6", "s8"}
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS[m] for m in ACTIVE_IMPLEMENTED_MODULES) == 189
    assert OUT_OF_SCOPE_MODULES == {"s7": 7}
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS.values()) == 196

    all_s2_caps = list_capabilities("s2")
    assert len(all_s2_caps) == 16
    assert all_s2_caps["S2.B3.offline_language_binding_qos_packaging_repr"].blackbox_public is False

    op_caps = {c for op in S2_OPERATORS.values() for c in op.capabilities}
    assert len(op_caps) == 15
    assert "S2.B3.offline_language_binding_qos_packaging_repr" not in op_caps

    cov = compute_taxonomy_coverage("s2", op_caps)
    assert cov["covered_capabilities"] == 15
    assert cov["total_capabilities"] == 16
    assert cov["capability_coverage_pct"] == 93.75
    assert cov["weighted_coverage_pct"] == 92.71
    assert cov["meets_80_pct_goal"] is True
    assert cov["meets_85_pct_goal"] is True

    mod_reports = {
        m: compute_taxonomy_coverage(
            m,
            {cid for cid, cap in list_capabilities(m).items() if cap.blackbox_public},
        )
        for m in ACTIVE_IMPLEMENTED_MODULES
    }
    rollup = compute_global_taxonomy_rollup(mod_reports)
    s7_sum = rollup["active_7module_summary"]
    assert s7_sum["historical_bug_denominator"] == 189
    assert s7_sum["covered_capabilities"] == 120
    assert s7_sum["total_capabilities"] == 124
    assert s7_sum["all_modules_at_least_80_pct"] is True

    full_8 = rollup["full_dds_three_8module_summary"]
    assert full_8["total_historical_bug_denominator"] == 196
    assert full_8["non_security_in_scope_bug_denominator"] == 189
    assert full_8["out_of_scope_modules"] == {"s7": 7}
    assert full_8["implemented_module_bug_denominator"] == 189
    assert full_8["implemented_share_of_total_pct"] == 96.43
    assert full_8["implemented_share_of_non_security_189_pct"] == 100.0
    assert full_8["global_weighted_coverage_of_196_pct"] >= 92.0
    assert full_8["non_security_weighted_coverage_of_189_pct"] >= 95.0


def test_s2_qos_and_cft_wire_encoders():
    assert encode_ownership_pid(1) == struct.pack("<I", 1)
    assert encode_ownership_strength_pid(50) == struct.pack("<i", 50)
    assert encode_destination_order_pid(1) == struct.pack("<I", 1)
    pres = encode_presentation_pid(2, coherent_access=True, ordered_access=True)
    assert len(pres) == 8 and pres[:4] == struct.pack("<I", 2)
    assert len(encode_history_pid(0, 15)) == 8
    assert len(encode_resource_limits_pid(4, 1, 3)) == 12
    assert len(encode_durability_service_pid(history_depth=5, max_samples=4)) == 28
    part_b = encode_partition_pid(["zone_a", "*"])
    assert len(part_b) % 4 == 0 and struct.unpack("<I", part_b[:4])[0] == 2
    cft_105 = encode_cft_property_pid("cft", "rt/t", "DDSSQL", "data = %0", [f"'P{i}'" for i in range(105)])
    assert len(cft_105) % 4 == 0 and len(cft_105) > 800


def test_s2_compositional_evolution_no_expectation_collisions():
    rng = random.Random(202609)
    rmws = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]
    for idx in range(40):
        case = generate_s2_evolved_case(rng, case_index=idx, rmws=rmws)
        assert case["depth"] in (2, 3)
        exp = case["oracle_expectations"]
        assert not (exp.get("expect_sub_incompat_qos") and exp.get("expect_partition_no_incompat_qos"))


def test_s2_precondition_gate_and_all_7_oracle_rules():
    fp = S2FactProducer()
    oracle = S2Oracle()

    # Unmet precondition -> strictly inconclusive, 0 SUT candidate credit
    unmet = fp.produce({"raw": {"target_ready": False, "seed_ready": False, "stimulus_applied": False}})
    v_unmet = oracle.evaluate(None, unmet)
    assert v_unmet["verdict"] == "inconclusive"
    assert v_unmet["candidate_eligible"] is False

    base_raw = {
        "rmw": "rmw_fastrtps_cpp",
        "qos_mode": "standard_sedp_rxo_and_key_flood",
        "target_ready": True,
        "seed_ready": True,
        "stimulus_applied": True,
        "wire_packet_count": 3,
        "peer_errors": [],
        "target_rc": 0,
        "target_signal": None,
        "target_timed_out": False,
        "oracle_expectations": {},
        "target_summary": {
            "base_rx": ["SEED_0", "HEALTH_0"],
            "test_rx": [],
            "test_rx_count": 0,
            "sub_incompat_qos": [],
            "pub_incompat_qos": [],
            "unhandled_errors": [],
            "graph_snapshot": {"graph_errors": []},
        },
        "qos_observations": {},
        "proc_pre": {"VmRSS": 50000, "VmSize": 300000, "fd_count": 95},
        "proc_peak": {"VmRSS": 51000, "VmSize": 301000, "fd_count": 96},
    }

    # 1. Crash
    assert oracle.evaluate(None, fp.produce({"raw": {**base_raw, "target_rc": -6, "target_signal": "SIGABRT"}}))["rule_id"] == RULE_QOS_CRASH

    # 2. RxO / Partition breach
    r_rxo = {
        **base_raw,
        "oracle_expectations": {"expect_reader_rxo_rejected": True, "rxo_policy_label": "destination_order_by_source_timestamp"},
        "qos_observations": {"rxo_reader_out_samples": 30},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_rxo}))["rule_id"] == RULE_QOS_RXO_PARTITION

    # 3. OwnershipStrength arbitration violation
    r_own = {
        **base_raw,
        "oracle_expectations": {"check_exclusive_strength_arbitration": True},
        "qos_observations": {"xml_exclusive_active_on_rmw": True, "low_strength_delivered_while_high_live": True},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_own}))["rule_id"] == RULE_QOS_OWNERSHIP_STRENGTH

    # 4. Inconsistent History x ResourceLimits silent truncation
    r_inc = {
        **base_raw,
        "oracle_expectations": {"check_xml_inconsistent_resource_limits": True},
        "qos_observations": {"inconsistent_qos_rejected_cleanly": False, "declared_tl_depth": 12, "actual_tl_retained_count": 3},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_inc}))["rule_id"] == RULE_QOS_INCONSISTENT_LIMITS

    # 5. History retention / TRANSIENT_LOCAL tail mismatch
    r_ret = {
        **base_raw,
        "oracle_expectations": {"expect_exact_tl_tail": True},
        "qos_observations": {"declared_depth": 5, "expected_tail": ["TL_13", "TL_14"], "actual_tl_rx": ["TL_14"], "exact_tail_matched": False},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_ret}))["rule_id"] == RULE_QOS_HISTORY_RETENTION

    # 6. Keyed-instance OOM / RSS spike
    r_oom = {**base_raw, "proc_peak": {"VmRSS": 140000, "VmSize": 301000, "fd_count": 96}}
    assert oracle.evaluate(None, fp.produce({"raw": r_oom}))["rule_id"] == RULE_QOS_INSTANCE_OOM_LEAK


def test_s2_cycle_ledger_replay_audit_and_7mod_cli_plan(tmp_path: Path):
    def custom_handler(scenario, prepared, execution):
        is_fast = execution["rmw"] == "rmw_fastrtps_cpp"
        return {
            "rmw": execution["rmw"],
            "peer_rmw": execution["rmw"],
            "domain_id": execution["domain_id"],
            "qos_mode": "standard_sedp_rxo_and_key_flood",
            "target_ready": True,
            "seed_ready": True,
            "stimulus_applied": True,
            "templates_captured": True,
            "wire_packet_count": 2,
            "peer_errors": [],
            "target_rc": 0,
            "target_signal": None,
            "target_timed_out": False,
            "target_summary": {
                "base_rx": ["SEED_0", "HEALTH_0"],
                "test_rx": [],
                "test_rx_count": 0,
                "sub_incompat_qos": [],
                "pub_incompat_qos": [] if is_fast else [[1, 1]],
                "unhandled_errors": [],
                "graph_snapshot": {"graph_errors": []},
            },
            "qos_observations": {"rxo_reader_out_samples": 24 if is_fast else 0},
            "proc_pre": {"VmRSS": 40000, "VmSize": 250000, "fd_count": 80},
            "proc_peak": {"VmRSS": 41000, "VmSize": 251000, "fd_count": 81},
        }

    carrier = _FakeS2Carrier(handler=custom_handler)
    profile = {
        "schema_version": "r2f.s2-fuzz-profile/v1",
        "profile_id": "s2-unit-test",
        "continuous_evolution": False,
        "artifact_diet": True,
        "rmws": ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"],
        "operators": ["b3_rxo_destination_order_by_source_vs_reception"],
        "budget": {"max_inputs": 2},
    }
    assert len(build_s2_plan(profile)) == 2

    cycle_dir = tmp_path / "cycle-0000"
    res = run_s2_cycle(
        cycle_dir,
        profile=profile,
        cycle_id="s2_ut",
        run_id="fuzz-s2ut.0000",
        execute=True,
        domain_id=125,
        carrier=carrier,
    )
    assert res["budget"]["executed"] == 2
    assert res["formal_root_cause_count"] == 1
    assert res["differential_count"] == 1
    assert len(evaluate_s2_cross_rmw_differential(res["results"])) == 1

    fast_entry = next(r for r in res["results"] if r["rmw"] == "rmw_fastrtps_cpp")
    rep = replay_s2_capsule(
        Path(fast_entry["capsule_path"]),
        output_dir=tmp_path / "replay-fast",
        domain_id=205,
        carrier=carrier,
    )
    assert rep["status"] == "pass" and rep["fresh_domain"] is True
    assert audit_s2_replay(Path(rep["report_path"]))["valid"] is True

    # Fast in-process CLI planning check for S2 & 7-module unified suite
    spec = importlib.util.spec_from_file_location("run_fuzz_campaign", REPO_ROOT / "scripts" / "run_fuzz_campaign.py")
    drv_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drv_mod)

    out_s2 = tmp_path / "plan_s2"
    assert drv_mod.main([
        "--exploratory-profile", str(REPO_ROOT / "config" / "s2_fuzz" / "profiles" / "s2-qos-resource-long.json"),
        "--cycle-id", "s2_plan_ut",
        "--output-root", str(out_s2),
        "--allow-dirty-source",
    ]) == 0
    j_s2 = json.loads((out_s2 / "campaign-journal.json").read_text())
    assert j_s2["total_selected"] == 50
    assert j_s2["taxonomy_coverage"]["capability_coverage_pct"] == 93.75
    assert j_s2["taxonomy_coverage"]["weighted_coverage_pct"] == 92.71

    out_7m = tmp_path / "plan_7mod"
    assert drv_mod.main([
        "--exploratory-profile", str(REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-7mod-suite.json"),
        "--cycle-id", "suite7_plan_ut",
        "--output-root", str(out_7m),
        "--allow-dirty-source",
    ]) == 0
    j_7m = json.loads((out_7m / "campaign-journal.json").read_text())
    assert j_7m["global_taxonomy_rollup"]["active_7module_summary"]["historical_bug_denominator"] == 189
    assert j_7m["global_taxonomy_rollup"]["full_dds_three_8module_summary"]["implemented_share_of_total_pct"] == 96.43
