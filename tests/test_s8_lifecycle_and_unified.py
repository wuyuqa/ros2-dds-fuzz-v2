"""Fast offline unit tests for S8_ENTITY_API_LIFECYCLE_STATUS and S1+S3+S5+S8 unified suite (< 5s)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys

import pytest

from r2f.core.registry import Registry
from r2f.core.taxonomy import (
    ACTIVE_FOUR_MODULES,
    ALL_DDS_THREE_L2_BUG_COUNTS,
    compute_global_taxonomy_rollup,
    compute_taxonomy_coverage,
    list_capabilities,
)
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s3.module import register as register_s3
from r2f.modules.s5.module import register as register_s5
from r2f.modules.s8.facts import S8FactProducer
from r2f.modules.s8.module import register as register_s8
from r2f.modules.s8.mutators import S8_OPERATORS, generate_s8_evolved_case
from r2f.modules.s8.oracles import (
    RULE_API_CONTRACT_CORRUPT,
    RULE_CALLBACK_VIOLATION,
    RULE_CROSS_RMW_DIFF,
    RULE_EXECUTOR_DEADLOCK,
    RULE_RESOURCE_LEAK,
    RULE_SERVICE_ACTION_VIOLATION,
    RULE_SIGNAL_CRASH,
    S8Oracle,
    evaluate_s8_cross_rmw_differential,
)
from r2f.modules.s8.runner import (
    audit_s8_replay,
    build_s8_plan,
    replay_s8_capsule,
    run_s8_cycle,
)

pytestmark = pytest.mark.s8
REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeS8Carrier:
    carrier_id = "rcl_lifecycle_loopback"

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
            raw = {
                "schema": "r2f.s8-lifecycle-raw/v1",
                "rmw": execution["rmw"],
                "operator_id": prepared["operator_id"],
                "operator_chain": prepared["operator_chain"],
                "family": prepared["family"],
                "executor_mode": prepared["executor_mode"],
                "target_ready": True,
                "target_returncode": 0,
                "target_signal": None,
                "target_timed_out": False,
                "target_stderr_tail": "",
                "target_summary": {
                    "entity_generation": 1,
                    "lifecycle_active": True,
                    "transitions": 0,
                    "rx_count": 4,
                    "rx_samples": ["HEALTH_FILTER_OK"],
                    "rx_source_timestamps": [],
                    "sub_matched_events": [[2, 2, 2, 2], [2, 0, 0, -2]],
                    "pub_matched_events": [[1, 1, 1, 1], [1, 0, 0, -1]],
                    "message_lost_events": [],
                    "unhandled_errors": [],
                },
                "peer_receipt": {
                    "steps_executed": [s["kind"] for s in prepared["steps"]],
                    "stimulus_actions_sent": 6,
                    "wire_packets_sent": 0,
                    "injected_packets": [{"dst_port": 7412, "raw_len": 40, "raw_hex": "52545053" * 10}],
                    "duplicate_goal_results": [],
                    "action_race_statuses": [],
                    "post_health_op_ok": True,
                    "post_health_action_ok": True,
                    "peer_errors": [],
                },
                "injected_packets": [{"dst_port": 7412, "raw_len": 40, "raw_hex": "52545053" * 10}],
                "proc_metrics": {"rss_delta_kb": 512, "vmsize_delta_kb": 1024, "fd_delta": 1},
            }
        raw_path = out_dir / "s8_lifecycle_raw.json"
        raw_bytes = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "carrier_id": self.carrier_id,
            "raw_path": str(raw_path),
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "raw": raw,
        }


def test_s8_registry_coexistence_and_100_pct_taxonomy_and_global_rollup():
    reg = Registry()
    register_s1(reg)
    register_s3(reg)
    register_s5(reg)
    s8_mod = register_s8(reg)
    assert s8_mod.id == "s8"
    assert len(s8_mod.targets) == 2

    all_s8_caps = set(list_capabilities("s8").keys())
    assert len(all_s8_caps) == 16
    covered = {cap for op in S8_OPERATORS.values() for cap in op.capabilities}
    cov_rep = compute_taxonomy_coverage("s8", covered)
    assert cov_rep["capability_coverage_pct"] == 100.0
    assert cov_rep["weighted_coverage_pct"] == 100.0
    assert cov_rep["meets_85_pct_goal"] is True

    # Global 196-bug catalog & 115-bug active 4-module rollup invariants
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS.values()) == 196
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS[m] for m in ACTIVE_FOUR_MODULES) == 115

    per_mod = {
        m: compute_taxonomy_coverage(m, list_capabilities(m).keys())
        for m in ACTIVE_FOUR_MODULES
    }
    rollup = compute_global_taxonomy_rollup(per_mod)
    assert rollup["active_4module_summary"]["historical_bug_denominator"] == 115
    assert rollup["active_4module_summary"]["weighted_coverage_pct"] == 100.0
    assert rollup["active_4module_summary"]["all_modules_at_least_80_pct"] is True
    assert rollup["full_dds_three_8module_summary"]["total_historical_bug_denominator"] == 196
    assert rollup["full_dds_three_8module_summary"]["implemented_module_bug_denominator"] == 115
    assert rollup["full_dds_three_8module_summary"]["global_weighted_coverage_of_196_pct"] == 58.67


def test_s8_compositional_evolution_avoids_waitset_action_conflict():
    rng = random.Random(42)
    rmws = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]
    for idx in range(30):
        case = generate_s8_evolved_case(rng, evolution_index=idx, rmws=rmws, seed=7)
        assert case["depth"] in (2, 3)
        kinds = [s["kind"] for s in case["steps"]]
        if any(k.startswith("action_") for k in kinds):
            assert case["executor_mode"] != "waitset_loop"
            assert case["raw_take_info"] is False


def test_s8_oracle_all_seven_rules_and_precondition_gate():
    fp = S8FactProducer()
    oracle = S8Oracle()

    # Precondition failure -> strictly inconclusive, never candidate_eligible
    unmet_facts = fp.produce({"raw": {"target_ready": False, "peer_receipt": {"stimulus_actions_sent": 0}}})
    v_unmet = oracle.evaluate(None, unmet_facts)
    assert v_unmet["verdict"] == "inconclusive"
    assert v_unmet["candidate_eligible"] is False

    base_raw = {
        "rmw": "rmw_fastrtps_cpp",
        "operator_id": "b1_inflight_cleanup_recreate_events",
        "executor_mode": "events_executor",
        "target_ready": True,
        "target_returncode": 0,
        "target_signal": None,
        "target_timed_out": False,
        "target_stderr_tail": "",
        "target_summary": {
            "entity_generation": 1,
            "lifecycle_active": True,
            "sub_matched_events": [[1, 1, 1, 1], [1, 0, 0, -1]],
            "pub_matched_events": [],
        },
        "peer_receipt": {"stimulus_actions_sent": 5, "post_health_op_ok": True, "post_health_action_ok": True},
        "proc_metrics": {"rss_delta_kb": 100, "fd_delta": 0},
    }

    # 1. Signal crash
    v_sig = oracle.evaluate(None, fp.produce({"raw": {**base_raw, "target_returncode": -11, "target_signal": "SIGSEGV"}}))
    assert v_sig["rule_id"] == RULE_SIGNAL_CRASH and v_sig["candidate_eligible"] is True

    # 2. Callback InvalidHandle / non-zero matched conservation
    v_ih = oracle.evaluate(None, fp.produce({"raw": {**base_raw, "target_returncode": 1, "target_stderr_tail": "InvalidHandle: cannot use Destroyable"}}))
    assert v_ih["rule_id"] == RULE_CALLBACK_VIOLATION
    v_mc = oracle.evaluate(None, fp.produce({"raw": {**base_raw, "target_summary": {"entity_generation": 1, "lifecycle_active": True, "sub_matched_events": [[2, 2, 2, 2], [2, 0, 1, -1]]}}}))
    assert v_mc["rule_id"] == RULE_CALLBACK_VIOLATION

    # 3. Executor deadlock
    v_dl = oracle.evaluate(None, fp.produce({"raw": {**base_raw, "target_timed_out": True, "target_signal": "SIGKILL"}}))
    assert v_dl["rule_id"] == RULE_EXECUTOR_DEADLOCK

    # 4. Action duplicate goal_id dropped response
    v_act = oracle.evaluate(None, fp.produce({"raw": {**base_raw, "peer_receipt": {**base_raw["peer_receipt"], "duplicate_goal_results": [True, "timeout"]}}}))
    assert v_act["rule_id"] == RULE_SERVICE_ACTION_VIOLATION

    # 5. Wire INFO_TS SampleInfo timestamp overflow
    v_ts = oracle.evaluate(None, fp.produce({"raw": {
        **base_raw,
        "target_summary": {
            **base_raw["target_summary"],
            "rx_source_timestamps": [{"data": "TS_time_infinite_2038_ff", "source_timestamp": -1}],
        },
    }}))
    assert v_ts["rule_id"] == RULE_API_CONTRACT_CORRUPT

    # 6. Resource leak
    v_leak = oracle.evaluate(None, fp.produce({"raw": {**base_raw, "proc_metrics": {"rss_delta_kb": 70000, "fd_delta": 5}}}))
    assert v_leak["rule_id"] == RULE_RESOURCE_LEAK

    # 7. Cross-RMW differential
    diffs = evaluate_s8_cross_rmw_differential([
        {"depth": 1, "operator_id": "b1_inflight_cleanup_recreate_events", "target_id": "t", "family": "S8.B1", "rmw": "rmw_fastrtps_cpp", "facts": {"preconditions_passed": True}, "verdict": v_sig},
        {"depth": 1, "operator_id": "b1_inflight_cleanup_recreate_events", "target_id": "t", "family": "S8.B1", "rmw": "rmw_cyclonedds_cpp", "facts": {"preconditions_passed": True}, "verdict": v_ih},
    ])
    assert len(diffs) == 1
    assert RULE_CROSS_RMW_DIFF == "lifecycle.cross_rmw_differential"


def test_s8_cycle_checkpoint_diet_and_fresh_domain_replay(tmp_path: Path):
    def fake_handler(scenario, prepared, execution):
        is_crash = (
            prepared["operator_id"] == "b1_inflight_cleanup_recreate_events"
            and execution["rmw"] == "rmw_fastrtps_cpp"
        )
        return {
            "schema": "r2f.s8-lifecycle-raw/v1",
            "rmw": execution["rmw"],
            "operator_id": prepared["operator_id"],
            "operator_chain": prepared["operator_chain"],
            "family": prepared["family"],
            "executor_mode": prepared["executor_mode"],
            "target_ready": True,
            "target_returncode": -11 if is_crash else 0,
            "target_signal": "SIGSEGV" if is_crash else None,
            "target_timed_out": False,
            "target_stderr_tail": "",
            "target_summary": {
                "entity_generation": 1,
                "lifecycle_active": True,
                "sub_matched_events": [[1, 1, 1, 1], [1, 0, 0, -1]],
                "pub_matched_events": [],
            },
            "peer_receipt": {
                "steps_executed": [s["kind"] for s in prepared["steps"]],
                "stimulus_actions_sent": 4,
                "injected_packets": [{"dst_port": 7410, "raw_len": 32, "raw_hex": "aa" * 32}],
                "post_health_op_ok": True,
                "post_health_action_ok": True,
            },
            "injected_packets": [{"dst_port": 7410, "raw_len": 32, "raw_hex": "aa" * 32}],
            "proc_metrics": {"rss_delta_kb": 128, "fd_delta": 0},
        }

    carrier = _FakeS8Carrier(fake_handler)
    profile = {
        "schema_version": "r2f.s8-fuzz-profile/v1",
        "profile_id": "s8-unit-test",
        "continuous_evolution": True,
        "artifact_diet": True,
        "checkpoint_every": 2,
        "operators": ["b1_lifecycle_transition_churn_single", "b1_inflight_cleanup_recreate_events"],
        "rmws": ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"],
        "budget": {"max_inputs": 6},
    }
    plan = build_s8_plan(profile)
    assert len(plan) == 4

    out_dir = tmp_path / "cycle"
    rep = run_s8_cycle(
        out_dir,
        profile=profile,
        cycle_id="unit_s8",
        run_id="run_s8_01",
        execute=True,
        domain_id=150,
        max_inputs=6,
        carrier=carrier,
    )
    assert rep["budget"]["depth1_executed"] == 4
    assert rep["budget"]["depth2_executed"] == 2
    assert rep["formal_root_cause_count"] >= 1
    assert rep["differential_count"] == 1

    # Verify ArtifactDiet stripped raw_hex on clean pass case-0000 and kept raw_hex on anomaly case-0002
    pass_raw = json.loads(Path(rep["results"][0]["raw_path"]).read_text(encoding="utf-8"))
    anom_entry = next(r for r in rep["results"] if r["verdict"]["verdict"] == "anomaly")
    anom_raw = json.loads(Path(anom_entry["raw_path"]).read_text(encoding="utf-8"))
    assert pass_raw["artifact_diet_applied"] is True
    assert "raw_hex" not in pass_raw["injected_packets"][0]
    assert "raw_hex" in anom_raw["injected_packets"][0]

    # Fresh-domain replay & read-only --verify audit
    replay_dir = tmp_path / "replay"
    replay_rep = replay_s8_capsule(
        Path(anom_entry["capsule_path"]),
        output_dir=replay_dir,
        domain_id=199,
        carrier=carrier,
    )
    assert replay_rep["status"] == "pass"
    assert replay_rep["fresh_domain"] is True
    audit = audit_s8_replay(Path(replay_rep["report_path"]))
    assert audit["valid"] is True


def test_unified_4module_suite_offline_planning(tmp_path: Path):
    out_root = tmp_path / "unified_plan"
    cmd = [
        sys.executable,
        str(REPO_ROOT / "scripts" / "run_fuzz_campaign.py"),
        "--exploratory-profile",
        str(REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-s1-s3-s5-s8-suite.json"),
        "--cycle-id",
        "unified_plan_test",
        "--output-root",
        str(out_root),
        "--allow-dirty-source",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    data = json.loads(res.stdout)
    assert data["stop_reason"] == "execute_false_planned_only"
    rollup = data["global_taxonomy_rollup"]
    assert rollup["active_4module_summary"]["historical_bug_denominator"] == 115
    assert rollup["full_dds_three_8module_summary"]["total_historical_bug_denominator"] == 196
    assert (out_root / "global_taxonomy_rollup.json").is_file()
    assert (out_root / "global_candidate_summary.json").is_file()
