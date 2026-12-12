#!/usr/bin/env python3
"""Offline cross-RMW root-cause aggregation, stability verification, and ddmin minimization CLI.

Mode A (single capsule):
  python3 scripts/triage_minimize.py --capsule <path/to/capsule.json> \\
    --output-dir results/triage-single --base-domain 180 --stability-repeats 2

Mode B (unified campaign batch triage):
  python3 scripts/triage_minimize.py --campaign-root results/issue10-e2e-7mod-audit-2026 \\
    --output-dir results/issue11-triage-2026 --base-domain 180 \\
    --stability-repeats 2 --max-candidates 10 --only-depth2-ddmin

Never modifies the original campaign-root or original capsule.json files.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from r2f.core.ddmin import extract_minimizable_unit, triage_and_minimize_capsule
from r2f.core.triage import aggregate_global_root_causes


BATCH_TRIAGE_SCHEMA = "r2f.batch-triage-summary/v1"


def _atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _render_batch_markdown(summary: Mapping[str, Any]) -> str:
    rc_sum = summary.get("global_root_cause_summary") or {}
    entries = list(summary.get("triage_results") or [])
    lines = [
        "# 离线根因聚合、稳定性复核与 `ddmin` 最小化报告",
        "",
        f"- **来源目录**：`{summary.get('campaign_root')}`",
        f"- **运行模式**：`{'DRY_RUN' if summary.get('dry_run') else 'LIVE_TRIAGE'}`",
        f"- **跨 RMW 根因聚合**：`{rc_sum.get('raw_formal_group_count', 0)}` 组单模块正式候选 → **`{rc_sum.get('deduplicated_root_cause_count', 0)}`** 项独立根因（跨双 RMW `{rc_sum.get('cross_rmw_root_cause_count', 0)}` 项，去重率 `{rc_sum.get('deduplication_reduction_pct', 0.0)}%`）",
        f"- **本批抽检数**：`{len(entries)}`（稳定复现 `{summary.get('stable_count', 0)}`，成功缩减 `{summary.get('minimized_count', 0)}`，波动 `flaky` `{summary.get('flaky_count', 0)}`）",
        "",
        "| Root Cause ID | 模块 | 影响 RMW | 规则 (`rule_id`) | 状态 | 稳定性 | 元素缩减 (`orig -> min`) | 压缩比 |",
        "| --- | :---: | --- | --- | :---: | :---: | :---: | :---: |",
    ]
    for e in entries:
        rmws = ", ".join(e.get("affected_rmws") or [])
        stab = f"{e.get('stability_passed', 0)}/{e.get('stability_repeats', 0)}" if not summary.get("dry_run") else "dry-run"
        shrink = f"{e.get('original_item_count', 0)} -> {e.get('minimized_item_count', 0)}"
        ratio = f"{round(100.0 * float(e.get('reduction_ratio', 0.0)), 1)}%"
        lines.append(
            f"| `{e.get('root_cause_id')}` | `{e.get('module_id')}` | `{rmws}` "
            f"| `{e.get('rule_id')}` | `{e.get('status')}` | `{stab}` | `{shrink}` | `{ratio}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _select_capsule_for_rc(rc: Mapping[str, Any], *, prefer_multi_item: bool) -> tuple[str | None, int]:
    """Pick the best existing capsule for a root cause (preferring multi-item if requested)."""
    candidates = list(rc.get("member_capsules") or [])
    rep = rc.get("representative_capsule_path")
    if rep and rep not in candidates:
        candidates.insert(0, rep)

    best_path: str | None = None
    best_count = -1
    for cp in candidates:
        p = Path(str(cp))
        if not p.is_file():
            continue
        try:
            unit = extract_minimizable_unit(json.loads(p.read_text(encoding="utf-8")))
            cnt = len(unit.items)
        except Exception:
            cnt = 0
        if prefer_multi_item:
            if cnt > best_count:
                best_count = cnt
                best_path = str(p)
        else:
            return str(p), cnt
    return best_path, max(0, best_count)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode_grp = parser.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--capsule", type=Path, help="Single capsule.json to stability-check and ddmin-minimize")
    mode_grp.add_argument("--campaign-root", type=Path, help="Unified campaign directory containing global_candidate_summary.json")

    parser.add_argument("--output-dir", type=Path, required=True, help="Output directory for offline triage artifacts")
    parser.add_argument("--base-domain", type=int, default=180, help="Starting fresh ROS_DOMAIN_ID (default: 180)")
    parser.add_argument("--stability-repeats", type=int, default=2, help="Fresh-domain stability repeats before ddmin (default: 2)")
    parser.add_argument("--max-ddmin-trials", type=int, default=12, help="Max ddmin replay trials per capsule (default: 12)")
    parser.add_argument("--no-ddmin", action="store_true", help="Only run stability verification, skip ddmin")
    parser.add_argument("--max-candidates", type=int, default=None, help="Batch mode: max root causes to triage")
    parser.add_argument("--only-depth2-ddmin", action="store_true", help="Batch mode: only run live triage on multi-item (minimizable >= 2) root causes")
    parser.add_argument("--dry-run", action="store_true", help="Aggregate and inspect capsules without executing live ROS replays")
    args = parser.parse_args(argv)

    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)

    # Mode A: single capsule
    if args.capsule is not None:
        cp = args.capsule.resolve()
        if not cp.is_file():
            parser.error(f"capsule not found: {cp}")
        if args.dry_run:
            cap_data = json.loads(cp.read_text(encoding="utf-8"))
            unit = extract_minimizable_unit(cap_data)
            res = {
                "schema": "r2f.capsule-triage-minimize/v1",
                "dry_run": True,
                "module_id": unit.module_id,
                "original_capsule_path": str(cp),
                "dimension": unit.dimension,
                "original_item_count": len(unit.items),
                "original_labels": list(unit.labels),
                "minimizable": len(unit.items) >= 2,
            }
            _atomic_json(out / "triage-minimize-report.json", res)
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0

        res = triage_and_minimize_capsule(
            cp,
            out,
            base_domain=args.base_domain,
            stability_repeats=args.stability_repeats,
            max_ddmin_trials=args.max_ddmin_trials,
            enable_ddmin=not args.no_ddmin,
        )
        print(json.dumps({
            k: res.get(k)
            for k in (
                "module_id",
                "operator_chain",
                "rule_id",
                "status",
                "stable",
                "verified",
                "stability_passed",
                "stability_repeats",
                "dimension",
                "original_item_count",
                "minimized_item_count",
                "reduction_ratio",
                "original_labels",
                "minimized_labels",
                "trials_executed",
                "minimal_capsule_path",
                "final_verify_report_path",
            )
        }, indent=2, ensure_ascii=False))
        return 0 if res.get("verified") else 2

    # Mode B: campaign-root batch triage
    camp_root = args.campaign_root.resolve()
    cand_path = camp_root / "global_candidate_summary.json"
    if not cand_path.is_file():
        parser.error(f"global_candidate_summary.json not found in {camp_root}")
    cand_data = json.loads(cand_path.read_text(encoding="utf-8"))
    formal_cands = list(cand_data.get("formal_candidates") or [])

    rc_summary = aggregate_global_root_causes(
        formal_cands,
        campaign_id=cand_data.get("campaign_id"),
        profile_id=cand_data.get("profile_id"),
    )

    triage_results: list[dict[str, Any]] = []
    stable_count = 0
    minimized_count = 0
    flaky_count = 0
    selected_count = 0
    dom_cursor = int(args.base_domain)

    for rc in rc_summary["root_causes"]:
        cap_path, item_count = _select_capsule_for_rc(rc, prefer_multi_item=bool(args.only_depth2_ddmin))
        if args.only_depth2_ddmin and item_count < 2:
            continue
        if args.max_candidates is not None and selected_count >= int(args.max_candidates):
            break
        selected_count += 1

        if args.dry_run or not cap_path:
            status = "dry_run" if args.dry_run else "missing_capsule"
            rc["triage_status"] = status
            triage_results.append({
                "root_cause_id": rc["root_cause_id"],
                "module_id": rc["module_id"],
                "affected_rmws": rc["affected_rmws"],
                "rule_id": rc["rule_id"],
                "canonical_bucket": rc["canonical_bucket"],
                "capsule_path": cap_path,
                "status": status,
                "stable": None,
                "verified": None,
                "original_item_count": item_count,
                "minimized_item_count": item_count,
                "reduction_ratio": 0.0,
            })
            continue

        sub_out = out / "candidates" / rc["root_cause_id"]
        res = triage_and_minimize_capsule(
            Path(cap_path),
            sub_out,
            base_domain=dom_cursor,
            stability_repeats=args.stability_repeats,
            max_ddmin_trials=args.max_ddmin_trials,
            enable_ddmin=not args.no_ddmin,
        )
        dom_cursor = 100 + ((dom_cursor - 100 + max(4, args.stability_repeats + res.get("trials_executed", 0) + 2)) % 130)

        rc["triage_status"] = res["status"]
        rc["minimal_capsule_path"] = res.get("minimal_capsule_path")
        rc["final_verify_report_path"] = res.get("final_verify_report_path")
        rc["reduction_ratio"] = res.get("reduction_ratio", 0.0)

        if res.get("stable"):
            stable_count += 1
        if res.get("status") == "minimized":
            minimized_count += 1
        if res.get("status") == "flaky":
            flaky_count += 1

        triage_results.append({
            "root_cause_id": rc["root_cause_id"],
            "module_id": rc["module_id"],
            "affected_rmws": rc["affected_rmws"],
            "rule_id": rc["rule_id"],
            "canonical_bucket": rc["canonical_bucket"],
            "capsule_path": cap_path,
            "status": res["status"],
            "stable": res["stable"],
            "verified": res["verified"],
            "stability_passed": res["stability_passed"],
            "stability_repeats": res["stability_repeats"],
            "original_item_count": res["original_item_count"],
            "minimized_item_count": res["minimized_item_count"],
            "reduction_ratio": res["reduction_ratio"],
            "original_labels": res["original_labels"],
            "minimized_labels": res["minimized_labels"],
            "trials_executed": res["trials_executed"],
            "minimal_capsule_path": res.get("minimal_capsule_path"),
            "final_verify_report_path": res.get("final_verify_report_path"),
        })

    rc_out_path = out / "global_root_cause_summary.json"
    _atomic_json(rc_out_path, rc_summary)

    batch_summary = {
        "schema": BATCH_TRIAGE_SCHEMA,
        "campaign_root": str(camp_root),
        "output_dir": str(out),
        "dry_run": bool(args.dry_run),
        "only_depth2_ddmin": bool(args.only_depth2_ddmin),
        "stability_repeats": int(args.stability_repeats),
        "global_root_cause_summary_path": str(rc_out_path),
        "global_root_cause_summary": {
            k: rc_summary[k]
            for k in (
                "raw_formal_group_count",
                "deduplicated_root_cause_count",
                "cross_rmw_root_cause_count",
                "deduplication_reduction_pct",
                "by_module",
            )
        },
        "triaged_count": len(triage_results),
        "stable_count": stable_count,
        "minimized_count": minimized_count,
        "flaky_count": flaky_count,
        "triage_results": triage_results,
    }
    sum_json_path = out / "triage_summary.json"
    _atomic_json(sum_json_path, batch_summary)
    sum_md_path = out / "triage_summary.md"
    sum_md_path.write_text(_render_batch_markdown(batch_summary), encoding="utf-8")

    print(json.dumps({
        "dry_run": batch_summary["dry_run"],
        "raw_formal_group_count": rc_summary["raw_formal_group_count"],
        "deduplicated_root_cause_count": rc_summary["deduplicated_root_cause_count"],
        "cross_rmw_root_cause_count": rc_summary["cross_rmw_root_cause_count"],
        "triaged_count": batch_summary["triaged_count"],
        "stable_count": stable_count,
        "minimized_count": minimized_count,
        "flaky_count": flaky_count,
        "triage_summary_path": str(sum_json_path),
        "triage_summary_md_path": str(sum_md_path),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
