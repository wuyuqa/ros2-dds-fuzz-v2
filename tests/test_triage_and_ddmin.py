"""Fast offline unit tests for Issue 11: cross-RMW root-cause aggregation & Zeller ddmin."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from r2f.core.ddmin import (
    ddmin_indices,
    extract_minimizable_unit,
    rebuild_capsule_with_subset,
    triage_and_minimize_capsule,
)
from r2f.core.triage import GLOBAL_ROOT_CAUSE_SCHEMA, aggregate_global_root_causes


pytestmark = pytest.mark.s8

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_stub_replay_and_audit(match_predicate, *, flaky_pattern=None):
    """Build deterministic offline stub (replay_fn, audit_fn) for ddmin unit tests."""
    call_idx = {"n": 0}

    def _replay(capsule_path: Path, *, output_dir: Path, domain_id: int) -> dict:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        cap = json.loads(Path(capsule_path).read_text(encoding="utf-8"))
        orig_dom = cap.get("original_domain_id")
        orig_v = cap.get("original_verdict") or {}
        idx = call_idx["n"]
        call_idx["n"] += 1

        if flaky_pattern is not None and idx < len(flaky_pattern):
            hit = bool(flaky_pattern[idx])
        else:
            hit = bool(match_predicate(cap))

        verdict = (
            dict(orig_v)
            if hit
            else {"verdict": "pass", "rule_id": None, "candidate_eligible": False}
        )
        raw_p = out / "raw.json"
        raw_p.write_text("{}", encoding="utf-8")
        rep_p = out / "replay-report.json"
        rep = {
            "schema": "r2f.stub-replay/v1",
            "status": "pass" if hit else "fail_divergence",
            "capsule_path": str(Path(capsule_path).resolve()),
            "original_domain_id": orig_dom,
            "replay_domain_id": int(domain_id),
            "fresh_domain": int(domain_id) != orig_dom,
            "real_ros_execution": True,
            "comparison_matches_original": hit,
            "original_verdict": orig_v,
            "replay_verdict": verdict,
            "raw_path": str(raw_p),
            "report_path": str(rep_p),
        }
        rep_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        return rep

    def _audit(report_path: Path) -> dict:
        data = json.loads(Path(report_path).read_text(encoding="utf-8"))
        ok = data.get("status") == "pass" and bool(data.get("comparison_matches_original"))
        return {
            "valid": ok,
            "fresh_domain": bool(data.get("fresh_domain")),
            "rule_id": (data.get("replay_verdict") or {}).get("rule_id"),
            "errors": [] if ok else ["stub divergence"],
        }

    return _replay, _audit


def test_cross_rmw_root_cause_aggregation_merges_shared_without_overmerging():
    samples = [
        # S4 shared across both RMWs -> 1 cross-RMW root cause
        {
            "candidate_id": "s4-1-fast",
            "module_id": "s4",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "xtypes.type_mismatch_false_match_or_coercion_breach",
            "failure_bucket": "sedp_conflicting_rihs01_type_hash_false_match",
            "severity": "high",
            "triggering_operators": ["b2_same_type_name_conflicting_rihs01_hash"],
            "capsule_path": "/tmp/cap_s4_f.json",
            "variant_count": 1,
        },
        {
            "candidate_id": "s4-1-cyc",
            "module_id": "s4",
            "rmw": "rmw_cyclonedds_cpp",
            "rule_id": "xtypes.type_mismatch_false_match_or_coercion_breach",
            "failure_bucket": "sedp_conflicting_rihs01_type_hash_false_match",
            "severity": "high",
            "triggering_operators": ["b2_same_type_name_conflicting_rihs01_hash"],
            "capsule_path": "/tmp/cap_s4_c.json",
            "variant_count": 1,
        },
        # S2 Fast DDS RxO sub-buckets -> 1 single-RMW root cause
        {
            "candidate_id": "s2-rxo-1",
            "module_id": "s2",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "qos.rxo_compatibility_or_partition_isolation_breach",
            "failure_bucket": "sedp_rxo_unvalidated_false_match:destination_order_by_source_timestamp",
            "severity": "high",
            "triggering_operators": ["b3_rxo_destination_order_by_source_vs_reception"],
            "variant_count": 2,
        },
        {
            "candidate_id": "s2-rxo-2",
            "module_id": "s2",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "qos.rxo_compatibility_or_partition_isolation_breach",
            "failure_bucket": "sedp_rxo_unvalidated_false_match:presentation_scope_coherent_ordered",
            "severity": "high",
            "triggering_operators": ["b3_rxo_presentation_group_coherent_ordered_reject"],
            "variant_count": 2,
        },
        # S5 Cyclone serdata swallowed family -> 1 single-RMW root cause
        {
            "candidate_id": "s5-cyc-1",
            "module_id": "s5",
            "rmw": "rmw_cyclonedds_cpp",
            "rule_id": "wire.malformed_payload_accepted",
            "failure_bucket": "malformed:fabricated_empty_string",
            "severity": "medium",
            "triggering_operators": ["b1.encap_cdr_be_mismatch"],
            "variant_count": 13,
        },
        {
            "candidate_id": "s5-cyc-2",
            "module_id": "s5",
            "rmw": "rmw_cyclonedds_cpp",
            "rule_id": "wire.malformed_payload_accepted",
            "failure_bucket": "malformed:complex_corrupt_accepted:ParameterEvent",
            "severity": "medium",
            "triggering_operators": ["evo.parameterevent+data_frag_split+append_garbage+encap_000b"],
            "variant_count": 1,
        },
        # S5 Fast DDS distinct frag bugs must NOT merge
        {
            "candidate_id": "s5-fast-leak",
            "module_id": "s5",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "wire.uninitialized_or_corrupt_data",
            "failure_bucket": "corrupt:frag_incomplete_uninit_leak",
            "severity": "high",
            "triggering_operators": ["b5.frag_data_and_frag_same_sn"],
            "variant_count": 2,
        },
        {
            "candidate_id": "s5-fast-hang",
            "module_id": "s5",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "wire.post_mutation_dos",
            "failure_bucket": "dos:frag_permanent_hang",
            "severity": "high",
            "triggering_operators": ["b5.frag_overlapping_huge_count"],
            "variant_count": 2,
        },
        # S6 localhost discovery range across both RMWs -> 1 cross-RMW root cause
        {
            "candidate_id": "s6-loc-f",
            "module_id": "s6",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "transport.isolation_breach_or_multihome_dup_delivery",
            "failure_bucket": "localhost_discovery_range_accepts_remote_lan_discovery_and_data",
            "severity": "high",
            "triggering_operators": ["b4_localhost_discovery_range_cross_netns_isolation"],
            "variant_count": 1,
        },
        {
            "candidate_id": "s6-loc-c",
            "module_id": "s6",
            "rmw": "rmw_cyclonedds_cpp",
            "rule_id": "transport.isolation_breach_or_multihome_dup_delivery",
            "failure_bucket": "localhost_discovery_range_accepts_remote_lan_discovery",
            "severity": "high",
            "triggering_operators": ["b4_localhost_discovery_range_cross_netns_isolation"],
            "variant_count": 2,
        },
        # S8 event handler invalid handle across executors -> 1 root cause
        {
            "candidate_id": "s8-ev-1",
            "module_id": "s8",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "lifecycle.callback_count_or_order_violation",
            "failure_bucket": "event_handler_invalid_handle:events_executor",
            "severity": "high",
            "triggering_operators": ["b1_inflight_cleanup_recreate_events"],
            "variant_count": 1,
        },
        {
            "candidate_id": "s8-ev-2",
            "module_id": "s8",
            "rmw": "rmw_fastrtps_cpp",
            "rule_id": "lifecycle.callback_count_or_order_violation",
            "failure_bucket": "event_handler_invalid_handle:multi_threaded",
            "severity": "high",
            "triggering_operators": ["b2_multithreaded_reentrant_churn"],
            "variant_count": 1,
        },
    ]

    summary = aggregate_global_root_causes(samples, campaign_id="test-camp", profile_id="test-prof")
    assert summary["schema"] == GLOBAL_ROOT_CAUSE_SCHEMA
    assert summary["raw_formal_group_count"] == 12
    assert summary["deduplicated_root_cause_count"] == 7
    assert summary["cross_rmw_root_cause_count"] == 2
    # Distinct S5 Fast DDS bugs remained strictly separated
    s5_keys = [rc["root_cause_key"] for rc in summary["root_causes"] if rc["module_id"] == "s5"]
    assert len(s5_keys) == 3
    assert any("corrupt:frag_incomplete_uninit_leak" in k for k in s5_keys)
    assert any("dos:frag_permanent_hang" in k for k in s5_keys)


def test_ddmin_single_culprit_and_synergistic_pair():
    # 5 -> 1 single culprit (index 2)
    kept1, trials1 = ddmin_indices(5, lambda idxs: 2 in idxs, max_trials=16)
    assert kept1 == [2]
    assert trials1 <= 8

    # 5 -> 2 synergistic pair (indices 1 and 4 must both be present)
    kept2, trials2 = ddmin_indices(5, lambda idxs: (1 in idxs and 4 in idxs), max_trials=20)
    assert kept2 == [1, 4]
    assert trials2 <= 16


def test_triage_minimize_s1_5steps_to_1_and_original_untouched(tmp_path: Path):
    cap_path = tmp_path / "orig_s1_capsule.json"
    orig_capsule = {
        "schema": "r2f.s1-discovery-capsule/v1",
        "module_id": "s1",
        "rmw": "rmw_fastrtps_cpp",
        "operator_id": "s1.composed.depth2",
        "operator_chain": "s1.evo.5steps",
        "original_domain_id": 180,
        "original_verdict": {
            "verdict": "anomaly",
            "rule_id": "discovery.graph_api_exception_or_corrupt",
            "candidate_eligible": True,
        },
        "prepared": {
            "operator_id": "s1.composed.depth2",
            "operator_chain": "s1.evo.5steps",
            "mutation_spec": {
                "operator_id": "s1.composed.depth2",
                "steps": [
                    {"kind": "spdp_announce", "peer_slot": 1},
                    {"kind": "sedp_sub_cft", "peer_slot": 1},
                    {"kind": "sedp_pub", "topic_mode": "bad_utf8", "peer_slot": 2},
                    {"kind": "spdp_dispose", "peer_slot": 1},
                    {"kind": "sedp_pub", "topic_mode": "normal", "peer_slot": 3},
                ],
            },
        },
    }
    orig_text = json.dumps(orig_capsule, indent=2)
    cap_path.write_text(orig_text, encoding="utf-8")

    # Only step with topic_mode == "bad_utf8" triggers the bug
    def _match(cap: dict) -> bool:
        steps = cap["prepared"]["mutation_spec"]["steps"]
        return any(s.get("topic_mode") == "bad_utf8" for s in steps)

    replay_fn, audit_fn = _make_stub_replay_and_audit(_match)
    res = triage_and_minimize_capsule(
        cap_path,
        tmp_path / "out_s1",
        base_domain=180,  # same as original_domain_id -> allocator must skip 180!
        stability_repeats=2,
        max_ddmin_trials=16,
        replay_fn=replay_fn,
        audit_fn=audit_fn,
    )

    assert res["status"] == "minimized"
    assert res["stable"] is True
    assert res["verified"] is True
    assert res["original_item_count"] == 5
    assert res["minimized_item_count"] == 1
    assert res["reduction_ratio"] == 0.8
    assert res["minimized_labels"] == ["sedp_pub:bad_utf8"]
    # Allocator skipped original_domain_id=180
    assert all(r["domain_id"] != 180 for r in res["stability_runs"])
    assert all(t["domain_id"] != 180 for t in res["trial_log"])
    # Original capsule untouched
    assert cap_path.read_text(encoding="utf-8") == orig_text
    # Minimal capsule verified on disk
    min_cap = json.loads(Path(res["minimal_capsule_path"]).read_text(encoding="utf-8"))
    assert len(min_cap["prepared"]["mutation_spec"]["steps"]) == 1
    assert min_cap["prepared"]["mutation_spec"]["steps"][0]["topic_mode"] == "bad_utf8"


def test_triage_minimize_s5_3layer_pruning_sets_identity_transform(tmp_path: Path):
    cap_path = tmp_path / "orig_s5_capsule.json"
    orig_capsule = {
        "schema": "r2f.s5-wire-capsule/v1",
        "module_id": "s5",
        "rmw": "rmw_cyclonedds_cpp",
        "operator_id": "composed.depth2",
        "operator_chain": "evo.parameterevent+data_frag_split+append_garbage+encap_000b",
        "mode": "single_shot",
        "original_domain_id": 176,
        "original_verdict": {
            "verdict": "anomaly",
            "rule_id": "wire.malformed_payload_accepted",
            "candidate_eligible": True,
        },
        "prepared": {
            "operator_id": "composed.depth2",
            "operator_chain": "evo.parameterevent+data_frag_split+append_garbage+encap_000b",
            "mode": "single_shot",
            "mutation_spec": {
                "operator_id": "composed.depth2",
                "seq_offset": 1,
                "layer2": {
                    "submsg_mode": "data_frag_split",
                    "frag_size": 64,
                    "add_inline_qos": False,
                    "iqos_sentinel": True,
                },
                "layer3": {
                    "encap_hex": "000b",
                    "transform": "append_garbage",
                    "extra_len": 64,
                },
            },
        },
    }
    cap_path.write_text(json.dumps(orig_capsule, indent=2), encoding="utf-8")

    # Only encap_hex == "000b" is needed (data_frag_split & append_garbage are redundant)
    def _match(cap: dict) -> bool:
        l3 = cap["prepared"]["mutation_spec"]["layer3"]
        return l3.get("encap_hex") == "000b"

    replay_fn, audit_fn = _make_stub_replay_and_audit(_match)
    res = triage_and_minimize_capsule(
        cap_path,
        tmp_path / "out_s5",
        base_domain=190,
        stability_repeats=2,
        replay_fn=replay_fn,
        audit_fn=audit_fn,
    )

    assert res["status"] == "minimized"
    assert res["dimension"] == "mutation_spec.s5_layers"
    assert res["original_item_count"] == 3
    assert res["minimized_item_count"] == 1
    assert res["minimized_labels"] == ["l3:encap_000b"]

    min_cap = json.loads(Path(res["minimal_capsule_path"]).read_text(encoding="utf-8"))
    ms = min_cap["prepared"]["mutation_spec"]
    assert ms["layer2"]["submsg_mode"] == "data"
    assert ms["layer3"]["encap_hex"] == "000b"
    # Critical anti-regression check: transform MUST be "identity" (not omitted!)
    assert ms["layer3"]["transform"] == "identity"


def test_triage_flaky_guard_skips_ddmin(tmp_path: Path):
    cap_path = tmp_path / "flaky_s8_capsule.json"
    orig_capsule = {
        "schema": "r2f.s8-lifecycle-capsule/v1",
        "module_id": "s8",
        "rmw": "rmw_fastrtps_cpp",
        "operator_id": "b2_multithreaded_reentrant_churn",
        "operator_chain": "b2_multithreaded_reentrant_churn",
        "original_domain_id": 194,
        "original_verdict": {
            "verdict": "anomaly",
            "rule_id": "lifecycle.callback_count_or_order_violation",
            "candidate_eligible": True,
        },
        "prepared": {
            "steps": [
                {"kind": "multi_peer_join_leave"},
                {"kind": "inflight_pub_during_cleanup"},
            ],
        },
    }
    cap_path.write_text(json.dumps(orig_capsule, indent=2), encoding="utf-8")

    # 1st repeat passes, 2nd fails -> flaky
    replay_fn, audit_fn = _make_stub_replay_and_audit(lambda _c: True, flaky_pattern=[True, False])
    res = triage_and_minimize_capsule(
        cap_path,
        tmp_path / "out_flaky",
        base_domain=200,
        stability_repeats=2,
        replay_fn=replay_fn,
        audit_fn=audit_fn,
    )
    assert res["status"] == "flaky"
    assert res["stable"] is False
    assert res["verified"] is False
    assert res["stability_passed"] == 1
    assert res["ddmin_executed"] is False
    assert res["trials_executed"] == 0
    assert res["minimal_capsule_path"] is None


def test_extract_and_rebuild_s2_wire_steps():
    cap = {
        "schema": "r2f.s2-qos-capsule/v1",
        "module_id": "s2",
        "operator_id": "b3_combo",
        "operator_chain": "a+b",
        "prepared": {
            "mutation_spec": {
                "wire_steps": [
                    {"kind": "sedp_rxo_writer", "rxo_mode": "truncated_pids"},
                    {"kind": "sedp_rxo_reader", "rxo_mode": "destination_order"},
                ]
            }
        },
    }
    unit = extract_minimizable_unit(cap)
    assert unit.dimension == "mutation_spec.wire_steps"
    assert len(unit.items) == 2
    sub = rebuild_capsule_with_subset(cap, unit, [1])
    assert len(sub["prepared"]["mutation_spec"]["wire_steps"]) == 1
    assert sub["prepared"]["mutation_spec"]["wire_steps"][0]["kind"] == "sedp_rxo_reader"


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_cli_triage_minimize_dry_run_and_unified_plan_emits_root_causes(tmp_path: Path):
    # 1. Unified 7-module offline plan emits global_root_cause_summary.json
    plan_out = tmp_path / "plan_7mod"
    run_mod = _load_script_module("run_fuzz_campaign_test", REPO_ROOT / "scripts" / "run_fuzz_campaign.py")
    rc = run_mod.main([
        "--exploratory-profile",
        str(REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-7mod-suite.json"),
        "--cycle-id",
        "issue11_offline_plan",
        "--output-root",
        str(plan_out),
        "--max-total-inputs",
        "14",
    ])
    assert rc == 0
    journal = json.loads((plan_out / "campaign-journal.json").read_text(encoding="utf-8"))
    rc_path = Path(journal["global_root_cause_summary_path"])
    assert rc_path.is_file()
    assert "deduplicated_root_cause_count" in journal
    audit = json.loads((plan_out / "pipeline_audit.json").read_text(encoding="utf-8"))
    assert "deduplicated_root_cause_count" in audit["totals"]

    # 2. triage_minimize.py --campaign-root --dry-run
    fake_camp = tmp_path / "fake_camp"
    fake_camp.mkdir()
    cap_p = fake_camp / "cap.json"
    cap_p.write_text(
        json.dumps(
            {
                "schema": "r2f.s8-lifecycle-capsule/v1",
                "module_id": "s8",
                "prepared": {"steps": [{"kind": "step_a"}, {"kind": "step_b"}]},
            }
        ),
        encoding="utf-8",
    )
    (fake_camp / "global_candidate_summary.json").write_text(
        json.dumps(
            {
                "schema": "r2f.global-candidate-summary/v1",
                "campaign_id": "fake",
                "formal_candidates": [
                    {
                        "candidate_id": "s8-a",
                        "module_id": "s8",
                        "rmw": "rmw_fastrtps_cpp",
                        "rule_id": "lifecycle.callback_count_or_order_violation",
                        "failure_bucket": "event_handler_invalid_handle:events_executor",
                        "severity": "high",
                        "capsule_path": str(cap_p),
                    },
                    {
                        "candidate_id": "s8-b",
                        "module_id": "s8",
                        "rmw": "rmw_cyclonedds_cpp",
                        "rule_id": "lifecycle.callback_count_or_order_violation",
                        "failure_bucket": "event_handler_invalid_handle:multi_threaded",
                        "severity": "high",
                        "capsule_path": str(cap_p),
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    triage_out = tmp_path / "triage_dry"
    triage_mod = _load_script_module("triage_minimize_test", REPO_ROOT / "scripts" / "triage_minimize.py")
    rc2 = triage_mod.main([
        "--campaign-root",
        str(fake_camp),
        "--output-dir",
        str(triage_out),
        "--only-depth2-ddmin",
        "--dry-run",
    ])
    assert rc2 == 0
    tsum = json.loads((triage_out / "triage_summary.json").read_text(encoding="utf-8"))
    assert tsum["dry_run"] is True
    assert tsum["global_root_cause_summary"]["raw_formal_group_count"] == 2
    assert tsum["global_root_cause_summary"]["deduplicated_root_cause_count"] == 1
    assert tsum["triaged_count"] == 1
    assert (triage_out / "triage_summary.md").is_file()
