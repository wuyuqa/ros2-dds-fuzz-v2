"""Unified 7-stage end-to-end pipeline completeness & side-channel auditor.

Audits any unified multi-module campaign across all 7 stages defined in the
functional design document:
  1. Model        (DDS_three taxonomy & SemanticTarget coverage)
  2. Input        (Structured Scenario compilation across dual RMWs)
  3. Precondition (PreconditionReport gating; 0 inconclusive candidate leaks)
  4. Mutation     (Depth-1 BFS breadth + Depth-2/3 compositional evolution)
  5. Side-Channel (Wire / Callbacks-Events / ROS Graph / /proc RSS+FD / Exit)
  6. Oracle       (pass/anomaly/inconclusive verdicts, cross-RMW diffs, ledger)
  7. Capsule      (ArtifactDiet + self-contained replayable capsule coverage)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from r2f.core.triage import _canonical_root_cause_bucket


PIPELINE_AUDIT_SCHEMA = "r2f.pipeline-completeness-audit/v1"
DISCOVERY_CURVE_SCHEMA = "r2f.discovery-curve/v1"


def _load_json(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _extract_precondition_passed(facts: Mapping[str, Any], verdict_label: str) -> bool | None:
    if isinstance(facts.get("preconditions_passed"), bool):
        return bool(facts["preconditions_passed"])
    for key in ("preconditions", "precondition_report"):
        block = facts.get(key)
        if isinstance(block, Mapping) and isinstance(block.get("passed"), bool):
            return bool(block["passed"])
    if isinstance(facts.get("injection_performed"), bool):
        return bool(facts["injection_performed"])
    if verdict_label == "inconclusive":
        return False
    return None


def _has_any_key(mapping: Mapping[str, Any], keys: Sequence[str]) -> bool:
    for k in keys:
        if k in mapping and mapping[k] is not None:
            return True
    return False


def _audit_single_module(cycle_entry: Mapping[str, Any], *, execute: bool) -> dict[str, Any]:
    mid = str(cycle_entry["module_id"])
    out_dir = Path(str(cycle_entry["output_dir"]))
    report = _load_json(out_dir / "report.json")
    tax = _load_json(cycle_entry.get("taxonomy_coverage_path") or (out_dir / "taxonomy_coverage.json"))
    ledger = _load_json(cycle_entry.get("candidate_ledger_path") or (out_dir / "candidate_ledger.json"))
    ckpt = _load_json(out_dir / "checkpoint.json")

    cases = list(report.get("cases") or report.get("results") or [])
    rmw_counts: dict[str, int] = {}
    depth1_count = 0
    depth2_count = 0
    depth3_plus_count = 0
    depth2_plus_count = 0
    turbo_batched_count = 0
    unique_operators: set[str] = set()
    unique_chains: set[str] = set()
    unique_targets: set[str] = set()

    pre_passed = 0
    pre_failed = 0
    pre_unknown = 0
    inconclusive_candidate_leaks = 0

    verdict_counts: dict[str, int] = {"pass": 0, "anomaly": 0, "inconclusive": 0, "other": 0}
    rule_hits: dict[str, int] = {}

    sc_wire = 0
    sc_callbacks_or_rx = 0
    sc_graph = 0
    sc_proc = 0
    sc_exit = 0
    sc_raw_hash = 0
    capsule_present = 0

    for c in cases:
        if not isinstance(c, Mapping):
            continue
        rmw = str(c.get("rmw") or "unknown")
        rmw_counts[rmw] = rmw_counts.get(rmw, 0) + 1

        depth = int(c.get("depth") or c.get("mutation_depth") or 1)
        if depth <= 1:
            depth1_count += 1
        elif depth == 2:
            depth2_count += 1
            depth2_plus_count += 1
        else:
            depth3_plus_count += 1
            depth2_plus_count += 1
        if c.get("turbo_batched"):
            turbo_batched_count += 1

        if c.get("operator_id"):
            unique_operators.add(str(c["operator_id"]))
        if c.get("operator_chain"):
            unique_chains.add(str(c["operator_chain"]))
        if c.get("target_id"):
            unique_targets.add(str(c["target_id"]))

        facts = c.get("facts") if isinstance(c.get("facts"), Mapping) else {}
        verdict = c.get("verdict") if isinstance(c.get("verdict"), Mapping) else {}
        v_label = str(verdict.get("verdict") or "other").lower()
        if v_label in verdict_counts:
            verdict_counts[v_label] += 1
        else:
            verdict_counts["other"] += 1

        rule_id = verdict.get("rule_id")
        if rule_id:
            rule_hits[str(rule_id)] = rule_hits.get(str(rule_id), 0) + 1

        pre_ok = _extract_precondition_passed(facts, v_label)
        if pre_ok is True:
            pre_passed += 1
        elif pre_ok is False:
            pre_failed += 1
        else:
            pre_unknown += 1

        if (pre_ok is False or v_label == "inconclusive") and bool(verdict.get("candidate_eligible")):
            inconclusive_candidate_leaks += 1

        # Multi-source side-channel presence audit
        if _has_any_key(
            facts,
            (
                "injected_packet_count",
                "wire_packet_count",
                "wire_packets_sent",
                "wire_traffic",
                "sut_response_packets",
                "udp_out_datagrams_window_delta",
            ),
        ):
            sc_wire += 1
        if _has_any_key(
            facts,
            (
                "health_probe_passed",
                "health_received_count",
                "health_rx_count",
                "rx_count",
                "received_count",
                "test_rx_count",
                "post_health_op_ok",
                "pub_incompat_qos_count",
                "sub_incompat_qos_count",
                "incompat_qos_count",
                "liveliness_callback_count",
                "deadline_callback_count",
                "pub_matched_events",
            ),
        ):
            sc_callbacks_or_rx += 1
        if _has_any_key(
            facts,
            (
                "graph_errors",
                "post_topics",
                "discovered_hashes",
                "remote_netns_lan_discovered_pubs",
                "post_synth_pub_count",
                "test_pub_hashes",
            ),
        ):
            sc_graph += 1
        if _has_any_key(
            facts,
            (
                "rss_delta_kb",
                "vmsize_delta_kb",
                "fd_delta",
                "cpu_delta_ticks",
                "sub_rss_delta_kb",
                "pub_rss_delta_kb",
                "proc_metrics",
            ),
        ) or bool(
            facts.get("obs_signal_crash")
            or facts.get("subscriber_signal_crash")
            or facts.get("sub_signal_crash")
            or facts.get("target_signal")
        ):
            sc_proc += 1
        if _has_any_key(
            facts,
            (
                "target_returncode",
                "obs_returncode",
                "subscriber_returncode",
                "sub_returncode",
                "pub_returncode",
                "target_signal",
                "subscriber_signal",
            ),
        ):
            sc_exit += 1
        if c.get("raw_sha256") or facts.get("raw_sha256") or c.get("turbo_batched"):
            sc_raw_hash += 1

        cap_path = c.get("capsule_path")
        if cap_path and Path(str(cap_path)).is_file():
            capsule_present += 1

    formal_cands = list(ledger.get("formal_candidates") or [])
    diff_cands = list(ledger.get("differential_candidates") or [])
    formal_with_capsule = sum(
        1
        for fc in formal_cands
        if isinstance(fc, Mapping)
        and (fc.get("capsule_path") or fc.get("representative_capsule_path"))
        and Path(str(fc.get("capsule_path") or fc.get("representative_capsule_path"))).is_file()
    )

    n_cases = len(cases)
    non_turbo_cases = max(0, n_cases - turbo_batched_count)
    pre_pass_rate = round((100.0 * pre_passed / n_cases), 2) if n_cases else 0.0

    stage_checks: dict[str, str] = {}
    if not execute:
        stage_checks = {
            "1_model": "pass" if int(tax.get("total_capabilities") or 0) > 0 else "fail",
            "2_input": "pass" if int(cycle_entry.get("selected") or 0) > 0 else "fail",
            "3_precondition": "planned_only",
            "4_mutation": "planned_only",
            "5_side_channel": "planned_only",
            "6_oracle": "planned_only",
            "7_capsule": "planned_only",
        }
        module_healthy = stage_checks["1_model"] == "pass" and stage_checks["2_input"] == "pass"
    else:
        stage_checks["1_model"] = (
            "pass" if float(tax.get("weighted_coverage_pct") or 0.0) >= 80.0 else "warn"
        )
        stage_checks["2_input"] = (
            "pass"
            if (n_cases > 0 and len(rmw_counts) >= 2 and len(unique_targets) >= 1)
            else "fail"
        )
        stage_checks["3_precondition"] = (
            "fail"
            if (inconclusive_candidate_leaks > 0 or pre_unknown > 0 or pre_passed == 0)
            else ("pass" if pre_pass_rate >= 85.0 else "warn")
        )
        stage_checks["4_mutation"] = (
            "pass"
            if (depth1_count > 0 and depth2_plus_count > 0 and bool(ckpt))
            else ("warn" if depth1_count > 0 else "fail")
        )
        stage_checks["5_side_channel"] = (
            "pass"
            if (
                n_cases > 0
                and sc_callbacks_or_rx == n_cases
                and sc_proc == n_cases
                and sc_exit == n_cases
                and sc_raw_hash == n_cases
            )
            else "warn"
        )
        stage_checks["6_oracle"] = (
            "pass"
            if (
                n_cases > 0
                and verdict_counts["other"] == 0
                and bool(ledger)
            )
            else "fail"
        )
        stage_checks["7_capsule"] = (
            "pass"
            if (
                formal_with_capsule == len(formal_cands)
                and (non_turbo_cases == 0 or capsule_present >= non_turbo_cases)
            )
            else "fail"
        )
        module_healthy = all(v != "fail" for v in stage_checks.values())

    return {
        "module_id": mid,
        "profile_id": cycle_entry.get("profile_id"),
        "stop_reason": cycle_entry.get("stop_reason"),
        "module_healthy": module_healthy,
        "stage_checks": stage_checks,
        "stage_1_model": {
            "l2_module": tax.get("l2_module"),
            "total_capabilities": tax.get("total_capabilities"),
            "covered_capabilities": tax.get("covered_capabilities"),
            "capability_coverage_pct": tax.get("capability_coverage_pct"),
            "weighted_coverage_pct": tax.get("weighted_coverage_pct"),
        },
        "stage_2_input": {
            "selected": int(cycle_entry.get("selected") or 0),
            "executed_cases": n_cases,
            "unique_targets": sorted(unique_targets),
            "rmw_distribution": rmw_counts,
        },
        "stage_3_precondition": {
            "passed": pre_passed,
            "failed_inconclusive": pre_failed,
            "unknown_missing": pre_unknown,
            "pass_rate_pct": pre_pass_rate,
            "inconclusive_candidate_leaks": inconclusive_candidate_leaks,
        },
        "stage_4_mutation": {
            "depth1_bfs_cases": depth1_count,
            "depth2_bfs_cases": depth2_count,
            "depth3_plus_bfs_cases": depth3_plus_count,
            "depth2_plus_combo_cases": depth2_plus_count,
            "turbo_batched_cases": turbo_batched_count,
            "unique_operators": len(unique_operators),
            "unique_operator_chains": len(unique_chains),
            "checkpoint_present": bool(ckpt),
            "checkpoint_status": ckpt.get("status"),
        },
        "stage_5_side_channel": {
            "wire_channel_cases": sc_wire,
            "callbacks_or_rx_cases": sc_callbacks_or_rx,
            "ros_graph_cases": sc_graph,
            "proc_rss_fd_cases": sc_proc,
            "process_exit_signal_cases": sc_exit,
            "raw_sha256_attested_cases": sc_raw_hash,
        },
        "stage_6_oracle_triage": {
            "verdicts": verdict_counts,
            "rule_hits": rule_hits,
            "formal_root_cause_count": len(formal_cands),
            "differential_group_count": len(diff_cands),
        },
        "stage_7_capsule_replay": {
            "case_capsules_present": capsule_present,
            "non_turbo_cases": non_turbo_cases,
            "formal_candidates_with_capsule": formal_with_capsule,
            "formal_candidates_total": len(formal_cands),
        },
    }


def build_pipeline_audit(
    module_cycles: Sequence[Mapping[str, Any]],
    global_rollup: Mapping[str, Any],
    global_candidate_summary: Mapping[str, Any],
    *,
    global_root_cause_summary: Mapping[str, Any] | None = None,
    execute: bool,
) -> dict[str, Any]:
    """Build a structured 7-stage end-to-end completeness audit across all suite modules."""
    by_module: dict[str, dict[str, Any]] = {}
    total_executed = 0
    total_d1 = 0
    total_d2 = 0
    total_d3 = 0
    total_pre_passed = 0
    total_pre_failed = 0
    total_leaks = 0
    total_formal = 0
    total_formal_with_capsule = 0
    total_diffs = 0

    for entry in module_cycles:
        mod_audit = _audit_single_module(entry, execute=execute)
        mid = mod_audit["module_id"]
        by_module[mid] = mod_audit
        total_executed += mod_audit["stage_2_input"]["executed_cases"]
        total_d1 += mod_audit["stage_4_mutation"]["depth1_bfs_cases"]
        total_d2 += mod_audit["stage_4_mutation"]["depth2_plus_combo_cases"]
        total_d3 += mod_audit["stage_4_mutation"]["depth3_plus_bfs_cases"]
        total_pre_passed += mod_audit["stage_3_precondition"]["passed"]
        total_pre_failed += mod_audit["stage_3_precondition"]["failed_inconclusive"]
        total_leaks += mod_audit["stage_3_precondition"]["inconclusive_candidate_leaks"]
        total_formal += mod_audit["stage_6_oracle_triage"]["formal_root_cause_count"]
        total_formal_with_capsule += mod_audit["stage_7_capsule_replay"]["formal_candidates_with_capsule"]
        total_diffs += mod_audit["stage_6_oracle_triage"]["differential_group_count"]

    overall_healthy = bool(by_module) and all(m["module_healthy"] for m in by_module.values()) and (total_leaks == 0)

    return {
        "schema": PIPELINE_AUDIT_SCHEMA,
        "execute": bool(execute),
        "overall_pipeline_healthy": overall_healthy,
        "module_count": len(by_module),
        "totals": {
            "executed_cases": total_executed,
            "depth1_bfs_cases": total_d1,
            "depth2_plus_combo_cases": total_d2,
            "depth3_plus_bfs_cases": total_d3,
            "precondition_passed": total_pre_passed,
            "precondition_failed_inconclusive": total_pre_failed,
            "precondition_pass_rate_pct": (
                round(100.0 * total_pre_passed / total_executed, 2) if total_executed else 0.0
            ),
            "inconclusive_candidate_leaks": total_leaks,
            "formal_root_cause_count": total_formal,
            "formal_candidates_with_capsule": total_formal_with_capsule,
            "differential_group_count": total_diffs,
            "global_candidate_summary_formal": int(
                global_candidate_summary.get("total_formal_root_cause_count") or 0
            ),
            "deduplicated_root_cause_count": int(
                (global_root_cause_summary or {}).get("deduplicated_root_cause_count")
                if global_root_cause_summary is not None
                else total_formal
            ),
            "cross_rmw_root_cause_count": int(
                (global_root_cause_summary or {}).get("cross_rmw_root_cause_count") or 0
            ),
        },
        "global_taxonomy_summary": global_rollup.get("full_dds_three_8module_summary") or {},
        "active_7module_summary": global_rollup.get("active_7module_summary") or {},
        "by_module": by_module,
    }


def render_pipeline_audit_markdown(audit: Mapping[str, Any]) -> str:
    """Render a concise Markdown 7-stage end-to-end completeness table."""
    totals = audit.get("totals") or {}
    g8 = audit.get("global_taxonomy_summary") or {}
    a7 = audit.get("active_7module_summary") or {}

    lines = [
        "# 七模块端到端全链路完备性体检报告（`pipeline_audit`）",
        "",
        f"- **执行模式**：`{'LIVE_EXECUTE' if audit.get('execute') else 'OFFLINE_PLAN_ONLY'}`",
        f"- **整链健康判定**：`overall_pipeline_healthy = {audit.get('overall_pipeline_healthy')}`",
        f"- **总执行用例**：`{totals.get('executed_cases', 0)}`（`Depth-1 BFS = {totals.get('depth1_bfs_cases', 0)}` + `Depth-2/3 组合 = {totals.get('depth2_plus_combo_cases', 0)}`）",
        f"- **前置门控通过率**：`{totals.get('precondition_pass_rate_pct', 0.0)}%`（`{totals.get('precondition_passed', 0)}/{totals.get('executed_cases', 0)}`，未满足门控泄漏候选 **`{totals.get('inconclusive_candidate_leaks', 0)}`**）",
        f"- **候选与胶囊闭环**：`{totals.get('formal_root_cause_count', 0)}` 组单模块正式候选 → 跨 RMW 全局聚合 **`{totals.get('deduplicated_root_cause_count', totals.get('formal_root_cause_count', 0))}`** 项独立根因（胶囊齐备率 `{totals.get('formal_candidates_with_capsule', 0)}/{totals.get('formal_root_cause_count', 0)}`）、`{totals.get('differential_group_count', 0)}` 组跨 RMW 差分",
        f"- **全局 Taxonomy 覆盖**：非 Security 7 模块加权 **`{a7.get('weighted_coverage_pct', 0.0)}%`**（`{a7.get('historical_bug_denominator', 189)}` 分母） / 未缩减全库 `196` 总分母加权 **`{g8.get('global_weighted_coverage_of_196_pct', 0.0)}%`**",
        "",
        "## 逐模块七阶段漏斗明细",
        "",
        "| 模块 | 1.模型覆盖 (能力/加权) | 2.输入例数 (双 RMW) | 3.前置通过率 (漏判) | 4.变异 (D1 BFS / D2+ 组合) | 5.侧信道采集 (回调/Proc/Exit/Wire) | 6.Oracle (pass/anom/inc / 正式候选 / 差分) | 7.胶囊闭环 | 综合判定 |",
        "| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for mid, m in (audit.get("by_module") or {}).items():
        s1 = m["stage_1_model"]
        s2 = m["stage_2_input"]
        s3 = m["stage_3_precondition"]
        s4 = m["stage_4_mutation"]
        s5 = m["stage_5_side_channel"]
        s6 = m["stage_6_oracle_triage"]
        s7 = m["stage_7_capsule_replay"]
        v = s6["verdicts"]
        rmw_str = "/".join(str(cnt) for _, cnt in sorted((s2.get("rmw_distribution") or {}).items())) or "-"
        lines.append(
            f"| `{mid}` | `{s1.get('capability_coverage_pct')}% / {s1.get('weighted_coverage_pct')}%` "
            f"| `{s2['executed_cases']}` (`{rmw_str}`) "
            f"| `{s3['pass_rate_pct']}%` (`leak={s3['inconclusive_candidate_leaks']}`) "
            f"| `{s4['depth1_bfs_cases']} / {s4['depth2_plus_combo_cases']}` (`ops={s4['unique_operators']}`) "
            f"| `{s5['callbacks_or_rx_cases']}/{s5['proc_rss_fd_cases']}/{s5['process_exit_signal_cases']}/{s5['wire_channel_cases']}` "
            f"| `{v['pass']}/{v['anomaly']}/{v['inconclusive']}` / `{s6['formal_root_cause_count']}` / `{s6['differential_group_count']}` "
            f"| `{s7['formal_candidates_with_capsule']}/{s7['formal_candidates_total']}` "
            f"| `{'PASS' if m['module_healthy'] else 'FAIL'}` |"
        )
    lines.append("")
    return "\n".join(lines)


def build_discovery_curve(
    module_cycles: Sequence[Mapping[str, Any]],
    *,
    execute: bool,
    wall_elapsed_sec: float | None = None,
    parallel_workers: int = 1,
) -> dict[str, Any]:
    """Build a time-indexed discovery saturation curve across all suite modules.

    Uses per-case ``campaign_elapsed_sec`` timestamps (falling back to linear
    interpolation when reading legacy reports) and canonical cross-RMW root-cause
    keys so ``R(t)`` directly tracks deduplicated independent root causes over time.
    """
    if not execute:
        return {
            "schema": DISCOVERY_CURVE_SCHEMA,
            "execute": False,
            "parallel_workers": int(parallel_workers),
            "wall_elapsed_sec": float(wall_elapsed_sec or 0.0),
            "total_cases": 0,
            "total_deduplicated_root_causes": 0,
            "time_to_first_rc_sec": None,
            "time_to_last_rc_sec": None,
            "by_depth_first_discovery": {"d1": 0, "d2": 0, "d3_plus": 0},
            "first_discovery_events": [],
            "time_series": [],
        }

    case_events: list[dict[str, Any]] = []
    cumulative_offset = 0.0
    for entry in module_cycles:
        mid = str(entry["module_id"])
        out_dir = Path(str(entry["output_dir"]))
        rep = _load_json(out_dir / "report.json")
        cases = list(rep.get("cases") or rep.get("results") or [])
        mod_elapsed = float(rep.get("elapsed_sec") or 0.0)
        n_cases = len(cases)
        # In serial mode, offset each module by prior modules' elapsed time; in parallel mode, use module-local elapsed
        base_off = cumulative_offset if int(parallel_workers) <= 1 else 0.0

        for idx, c in enumerate(cases):
            if not isinstance(c, Mapping):
                continue
            local_t = c.get("campaign_elapsed_sec")
            if local_t is None:
                local_t = round(mod_elapsed * ((idx + 1) / max(1, n_cases)), 4) if mod_elapsed > 0 else float(idx)
            t_abs = round(base_off + float(local_t), 4)
            depth = int(c.get("depth") or c.get("mutation_depth") or 1)
            verdict = c.get("verdict") if isinstance(c.get("verdict"), Mapping) else {}
            is_cand = verdict.get("verdict") == "anomaly" and bool(verdict.get("candidate_eligible"))
            rc_key = None
            canon_bucket = None
            rule_id = verdict.get("rule_id")
            if is_cand:
                ck = verdict.get("candidate_key") if isinstance(verdict.get("candidate_key"), Mapping) else {}
                fb = str(ck.get("failure_bucket") or verdict.get("failure_bucket") or "unknown")
                rmw = str(c.get("rmw") or "unknown")
                scope_tag, canon_bucket = _canonical_root_cause_bucket(mid, rmw, str(rule_id or "unknown"), fb)
                rc_key = f"{mid}|{scope_tag}|{rule_id}|{canon_bucket}"

            case_events.append({
                "elapsed_sec": t_abs,
                "module_id": mid,
                "case_index": int(c.get("case_index", idx)),
                "depth": depth,
                "rmw": str(c.get("rmw") or "unknown"),
                "operator_chain": str(c.get("operator_chain") or c.get("operator_id") or ""),
                "rule_id": rule_id,
                "canonical_bucket": canon_bucket,
                "root_cause_key": rc_key,
            })

        cumulative_offset += mod_elapsed

    case_events.sort(key=lambda e: (e["elapsed_sec"], e["module_id"], e["case_index"]))

    seen_rc: set[str] = set()
    first_events: list[dict[str, Any]] = []
    time_series: list[dict[str, Any]] = []
    by_depth = {"d1": 0, "d2": 0, "d3_plus": 0}

    for n_so_far, ev in enumerate(case_events, start=1):
        rc_key = ev["root_cause_key"]
        if rc_key and rc_key not in seen_rc:
            seen_rc.add(rc_key)
            d = ev["depth"]
            d_lbl = "d1" if d <= 1 else ("d2" if d == 2 else "d3_plus")
            by_depth[d_lbl] += 1
            first_events.append({
                "order": len(first_events) + 1,
                "elapsed_sec": ev["elapsed_sec"],
                "cumulative_cases": n_so_far,
                "module_id": ev["module_id"],
                "rmw": ev["rmw"],
                "depth": d,
                "operator_chain": ev["operator_chain"],
                "rule_id": ev["rule_id"],
                "canonical_bucket": ev["canonical_bucket"],
                "root_cause_key": rc_key,
            })
            time_series.append({
                "elapsed_sec": ev["elapsed_sec"],
                "cumulative_cases": n_so_far,
                "cumulative_root_causes": len(seen_rc),
                "by_depth": dict(by_depth),
            })

    if case_events:
        final_t = round(float(wall_elapsed_sec) if wall_elapsed_sec is not None else case_events[-1]["elapsed_sec"], 4)
        if not time_series or time_series[-1]["cumulative_cases"] != len(case_events):
            time_series.append({
                "elapsed_sec": final_t,
                "cumulative_cases": len(case_events),
                "cumulative_root_causes": len(seen_rc),
                "by_depth": dict(by_depth),
            })

    return {
        "schema": DISCOVERY_CURVE_SCHEMA,
        "execute": True,
        "parallel_workers": int(parallel_workers),
        "wall_elapsed_sec": round(
            float(wall_elapsed_sec) if wall_elapsed_sec is not None else (case_events[-1]["elapsed_sec"] if case_events else 0.0),
            4,
        ),
        "total_cases": len(case_events),
        "total_deduplicated_root_causes": len(seen_rc),
        "time_to_first_rc_sec": first_events[0]["elapsed_sec"] if first_events else None,
        "time_to_last_rc_sec": first_events[-1]["elapsed_sec"] if first_events else None,
        "by_depth_first_discovery": by_depth,
        "first_discovery_events": first_events,
        "time_series": time_series,
    }
