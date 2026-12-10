"""Fast offline tests for the unified 7-stage pipeline completeness auditor."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from r2f.core.pipeline_audit import (
    PIPELINE_AUDIT_SCHEMA,
    build_pipeline_audit,
    render_pipeline_audit_markdown,
)
from r2f.modules.s5.facts import S5FactProducer

REPO_ROOT = Path(__file__).resolve().parents[1]

pytestmark = [pytest.mark.s8]


def _write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def test_pipeline_audit_live_healthy_and_leak_detection(tmp_path: Path):
    mod_dir = tmp_path / "module-s2" / "cycle-0000"
    cap1 = _write_json(mod_dir / "cases" / "c0" / "capsule.json", {"module_id": "s2"})
    cap2 = _write_json(mod_dir / "cases" / "c1" / "capsule.json", {"module_id": "s2"})
    _write_json(
        mod_dir / "report.json",
        {
            "cases": [
                {
                    "case_index": 0,
                    "depth": 1,
                    "rmw": "rmw_fastrtps_cpp",
                    "target_id": "qos.rxo.v1",
                    "operator_id": "op_a",
                    "operator_chain": "op_a",
                    "raw_sha256": "aaa",
                    "capsule_path": str(cap1),
                    "facts": {
                        "preconditions_passed": True,
                        "wire_packet_count": 4,
                        "health_rx_count": 3,
                        "graph_errors": [],
                        "rss_delta_kb": 12,
                        "target_returncode": 0,
                    },
                    "verdict": {
                        "verdict": "anomaly",
                        "candidate_eligible": True,
                        "rule_id": "R_RXO_BYPASS",
                    },
                },
                {
                    "case_index": 1,
                    "depth": 2,
                    "rmw": "rmw_cyclonedds_cpp",
                    "target_id": "qos.rxo.v1",
                    "operator_id": "op_b",
                    "operator_chain": "op_a+op_b",
                    "raw_sha256": "bbb",
                    "capsule_path": str(cap2),
                    "facts": {
                        "preconditions_passed": True,
                        "wire_packet_count": 6,
                        "health_rx_count": 4,
                        "graph_errors": [],
                        "rss_delta_kb": 8,
                        "target_returncode": 0,
                    },
                    "verdict": {
                        "verdict": "pass",
                        "candidate_eligible": False,
                        "rule_id": None,
                    },
                },
            ]
        },
    )
    tax_path = _write_json(
        mod_dir / "taxonomy_coverage.json",
        {
            "l2_module": "S2_QOS_POLICY_HISTORY_RESOURCE",
            "total_capabilities": 16,
            "covered_capabilities": 15,
            "capability_coverage_pct": 93.75,
            "weighted_coverage_pct": 92.71,
        },
    )
    led_path = _write_json(
        mod_dir / "candidate_ledger.json",
        {
            "formal_candidates": [{"coarse_key": "k1", "capsule_path": str(cap1)}],
            "differential_candidates": [{"key": "d1"}],
        },
    )
    _write_json(mod_dir / "checkpoint.json", {"status": "completed"})

    cycles = [
        {
            "module_id": "s2",
            "profile_id": "s2-qos-resource-long",
            "output_dir": str(mod_dir),
            "stop_reason": "max_inputs_reached",
            "selected": 2,
            "executed": 2,
            "taxonomy_coverage_path": str(tax_path),
            "candidate_ledger_path": str(led_path),
        }
    ]
    audit = build_pipeline_audit(
        cycles,
        {"active_7module_summary": {"weighted_coverage_pct": 95.74}, "full_dds_three_8module_summary": {"global_weighted_coverage_of_196_pct": 92.32}},
        {"total_formal_root_cause_count": 1},
        execute=True,
    )
    assert audit["schema"] == PIPELINE_AUDIT_SCHEMA
    assert audit["overall_pipeline_healthy"] is True
    assert audit["totals"]["inconclusive_candidate_leaks"] == 0
    assert audit["by_module"]["s2"]["stage_checks"] == {
        "1_model": "pass",
        "2_input": "pass",
        "3_precondition": "pass",
        "4_mutation": "pass",
        "5_side_channel": "pass",
        "6_oracle": "pass",
        "7_capsule": "pass",
    }
    md = render_pipeline_audit_markdown(audit)
    assert "overall_pipeline_healthy = True" in md
    assert "| `s2` |" in md

    # Now inject an illegal inconclusive-with-candidate_eligible leak and confirm hard failure
    rep = json.loads((mod_dir / "report.json").read_text(encoding="utf-8"))
    rep["cases"][1]["facts"]["preconditions_passed"] = False
    rep["cases"][1]["verdict"] = {"verdict": "inconclusive", "candidate_eligible": True, "rule_id": "BAD_LEAK"}
    _write_json(mod_dir / "report.json", rep)

    bad_audit = build_pipeline_audit(cycles, {}, {}, execute=True)
    assert bad_audit["overall_pipeline_healthy"] is False
    assert bad_audit["totals"]["inconclusive_candidate_leaks"] == 1
    assert bad_audit["by_module"]["s2"]["stage_checks"]["3_precondition"] == "fail"


def test_s5_fact_producer_emits_unified_preconditions_passed():
    facts = S5FactProducer().produce(
        {
            "mode": "single_shot",
            "operator_id": "b1.encap_cdr_be",
            "msg_type": "String",
            "nonce": "n1",
            "template_captured": True,
            "injected_packets": [{"submessage_kind": "DATA", "raw_sha256": "abc"}],
            "rx_events": [{"value": "SEED_n1_0"}, {"value": "HEALTH_n1_0"}],
            "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            "proc_metrics": {"rss_delta_kb": 16, "fd_delta": 0},
        }
    )
    assert facts["preconditions_passed"] is True
    assert facts["preconditions"]["passed"] is True


def test_unified_7mod_suite_uses_s5_long_and_emits_pipeline_audit(tmp_path: Path):
    suite_path = REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-7mod-suite.json"
    suite = json.loads(suite_path.read_text(encoding="utf-8"))
    s5_entry = next(m for m in suite["modules"] if m["module_id"] == "s5")
    assert s5_entry["profile_path"].endswith("s5-wire-cdr-long.json")

    out_root = tmp_path / "suite7_audit_plan"
    res = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "run_fuzz_campaign.py"),
            "--exploratory-profile",
            str(suite_path),
            "--cycle-id",
            "suite7_audit_plan_test",
            "--output-root",
            str(out_root),
            "--allow-dirty-source",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    out_json = json.loads(res.stdout)
    assert out_json["stop_reason"] == "execute_false_planned_only"
    assert out_json["overall_pipeline_healthy"] is True
    assert (out_root / "pipeline_audit.json").is_file()
    assert (out_root / "pipeline_audit.md").is_file()
    audit = json.loads((out_root / "pipeline_audit.json").read_text(encoding="utf-8"))
    assert audit["module_count"] == 7
    assert set(audit["by_module"].keys()) == {"s1", "s2", "s3", "s4", "s5", "s6", "s8"}
    assert audit["overall_pipeline_healthy"] is True
