#!/usr/bin/env python3
"""Continue bounded exploratory batches until a named finding or a hard cap.

The single cycle stays bounded (``budget.max_inputs``/``max_seconds``) and keeps
its cumulative checkpoint contract. Each batch gets a profile-sized input/time
allowance, clipped by explicit campaign limits, and a fresh output directory.
The previous checkpoint and its evidence stay read-only.  Stopping is always
explicit (``candidate_found``/``anomaly_found``/abort/one of the caps).

Planning-only (no ``--execute``) performs exactly one cycle and stops; a plan is
not execution evidence and never satisfies the stop condition.
"""
import argparse
import concurrent.futures
import json
import math
import os
import time
import uuid
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from r2f.campaign.checkpoint import load_checkpoint, make_checkpoint_hook
from r2f.campaign.corpus import corpus_from_profile
from r2f.campaign.feedback import FeedbackLog
from r2f.campaign.identity import source_manifest
from r2f.campaign.runner import (RUNTIME_BOUNDARIES, run_exploratory_cycle,
                                 runtime_for_boundary)
from r2f.campaign.scheduler import ExploratoryScheduler
from r2f.campaign.sut_support import policy_from as candidate_policy
from r2f.core.pipeline_audit import (
    build_discovery_curve,
    build_pipeline_audit,
    render_pipeline_audit_markdown,
)
from r2f.core.triage import aggregate_global_root_causes
from r2f.core.taxonomy import (
    compute_global_taxonomy_rollup,
    compute_taxonomy_coverage,
    infer_s1_capabilities,
)
from r2f.modules.s1.cross_rmw_discovery import (
    is_s1_cross_rmw_profile,
    run_s1_cross_rmw_cycle,
)
from r2f.modules.s1.discovery_fuzz import is_s1_disc_profile, run_s1_disc_cycle
from r2f.modules.s2.runner import is_s2_profile, run_s2_cycle
from r2f.modules.s3.runner import is_s3_profile, run_s3_cycle
from r2f.modules.s4.runner import is_s4_profile, run_s4_cycle
from r2f.modules.s5.runner import is_s5_profile, run_s5_cycle
from r2f.modules.s6.runner import is_s6_profile, run_s6_cycle
from r2f.modules.s8.runner import is_s8_profile, run_s8_cycle


UNIFIED_SUITE_SCHEMA = "r2f.unified-suite-profile/v1"


def is_unified_suite_profile(profile):
    return isinstance(profile, dict) and profile.get("schema_version") == UNIFIED_SUITE_SCHEMA


def plan_parallel_worker_bins(jobs: list[dict], workers: int) -> list[list[dict]]:
    """Pack module jobs into balanced worker bins via LPT, ordered shortest-first within each bin.

    Longest-Processing-Time-first packing balances total runtime across parallel workers so heavy
    deep-stateful modules (e.g. S5/S3/S8) are never straggler-clipped by ``suite_deadline``.
    Running each bin's assigned jobs in ascending duration order completes fast-saturating Depth-1
    modules first for stronger early/anytime discovery curves without sacrificing utilization.
    """
    if not jobs:
        return []
    n_bins = max(1, min(int(workers), len(jobs)))
    loads = [0.0] * n_bins
    bins: list[list[dict]] = [[] for _ in range(n_bins)]
    ordered = sorted(
        jobs,
        key=lambda j: (-(float(j.get("mod_max_sec") or 0.0)), int(j.get("idx", 0))),
    )
    for job in ordered:
        bi = min(range(n_bins), key=lambda i: (loads[i], i))
        loads[bi] += float(job.get("mod_max_sec") or 0.0)
        bins[bi].append(job)
    for bi in range(n_bins):
        bins[bi].sort(key=lambda j: (float(j.get("mod_max_sec") or 0.0), int(j.get("idx", 0))))
    return bins


def _atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")
    temporary.replace(path)


def _scheduler(profile, cycle_id, source, corpus, feedback, scheduler_policy, seed):
    options = {} if scheduler_policy is None else {"policy": scheduler_policy}
    if scheduler_policy == "bfs":
        from r2f.campaign.search_frontier import search_settings
        bounds = search_settings(profile.get("search"))
        if "topology_search" not in profile:
            options.update(search=bounds,
                           sampling_kinds=profile.get("sampling_kinds"),
                           sampling_weight=profile.get("sampling_weight"))
    scheduler = ExploratoryScheduler(
        corpus, feedback,
        rng_seed=0 if seed is None else seed,
        warmup=profile.get("budget", {}).get("warmup_inputs", 10),
        **options)
    if scheduler_policy == "bfs" and "topology_search" in profile:
        from r2f.campaign.topology_search import descriptor
        scheduler.configure_search(bounds, descriptor(
            profile["topology_search"], profile["operator_whitelist"]))
    return scheduler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exploratory-profile", type=Path, required=True)
    parser.add_argument("--cycle-id", required=True)
    parser.add_argument("--output-root", type=Path, required=True,
                        help="new empty directory; each cycle gets a child directory")
    parser.add_argument("--domain-id", type=int, default=173)
    parser.add_argument("--runtime-boundary", choices=RUNTIME_BOUNDARIES, default="host")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--scheduler-policy", choices=("fair", "feedback", "bfs"))
    parser.add_argument("--max-cycles", type=int, default=1)
    parser.add_argument("--max-total-inputs", type=int,
                        help="cumulative selected-input cap across cycles")
    parser.add_argument("--max-wall-seconds", type=float,
                        help="cooperative wall-clock cap; checked before new runtime dispatches")
    parser.add_argument("--time-budget", type=float,
                        help="pure time-driven long-fuzz budget in seconds: unlocks max_inputs caps on continuous profiles so Depth-2/3 BFS consumes full budget")
    parser.add_argument("--workers", type=int, default=1,
                        help="cross-module parallel worker count for unified suite (1..4, default 1; strictly disjoint ROS_DOMAIN_ID buckets)")
    parser.add_argument("--confirm-repeats", type=int,
                        help="deprecated inline repeat count; only 0 is accepted; use canonical replay")
    parser.add_argument("--stop-on-candidate", action="store_true",
                        help="stop once a supported candidate is named")
    parser.add_argument("--stop-on-anomaly", action="store_true",
                        help="stop on any named SUT anomaly, supported or not")
    parser.add_argument("--resume-from", type=Path,
                        help="checkpoint.json to continue from before the first new cycle")
    parser.add_argument("--allow-dirty-source", action="store_true",
                        help="exploratory opt-in: allow dirty working tree while still checking behavior_tree_sha256 stability")
    parser.add_argument("--explore-light", action="store_true",
                        help="exploratory shortcut: relax dirty-tree block on exploratory profiles while preserving behavior_tree_sha256 check")
    args = parser.parse_args(argv)
    if args.allow_dirty_source or args.explore_light:
        os.environ["R2F_EXPLORATORY_ALLOW_DIRTY"] = "1"

    if args.max_cycles < 1:
        parser.error("--max-cycles must be >= 1")
    if args.max_total_inputs is not None and args.max_total_inputs < 1:
        parser.error("--max-total-inputs must be >= 1")
    if args.max_wall_seconds is not None and (not math.isfinite(args.max_wall_seconds)
                                               or args.max_wall_seconds <= 0):
        parser.error("--max-wall-seconds must be finite and positive")
    if args.time_budget is not None and (not math.isfinite(args.time_budget)
                                         or args.time_budget <= 0):
        parser.error("--time-budget must be finite and positive")
    if args.workers < 1 or args.workers > 4:
        parser.error("--workers must be between 1 and 4")

    effective_wall_seconds = (
        float(args.time_budget)
        if args.time_budget is not None
        else (float(args.max_wall_seconds) if args.max_wall_seconds is not None else None)
    )
    time_budget_mode = args.time_budget is not None

    profile = json.loads(args.exploratory_profile.read_text())
    if profile.get("allow_dirty_explore") or (
        profile.get("campaign_kind") == "exploratory"
        and (args.explore_light or str(profile.get("profile_id", "")).endswith("-explore"))
    ):
        os.environ["R2F_EXPLORATORY_ALLOW_DIRTY"] = "1"
    source = source_manifest(Path(__file__).resolve().parents[1])

    if is_unified_suite_profile(profile):
        repo_root = Path(__file__).resolve().parents[1]
        root = args.output_root.resolve()
        if root.exists() and any(root.iterdir()):
            parser.error("output root must be new or empty: " + str(root))
        root.mkdir(parents=True, exist_ok=True)
        campaign_id = "fuzz-" + uuid.uuid4().hex
        suite_started = time.monotonic()
        suite_deadline = (
            None if effective_wall_seconds is None else (suite_started + float(effective_wall_seconds))
        )

        module_entries = list(profile.get("modules") or [])
        n_mods = max(1, len(module_entries))
        workers = min(int(args.workers), n_mods) if args.execute else 1

        dispatch_table = {
            "s1": (is_s1_disc_profile, run_s1_disc_cycle),
            "s2": (is_s2_profile, run_s2_cycle),
            "s3": (is_s3_profile, run_s3_cycle),
            "s4": (is_s4_profile, run_s4_cycle),
            "s5": (is_s5_profile, run_s5_cycle),
            "s6": (is_s6_profile, run_s6_cycle),
            "s8": (is_s8_profile, run_s8_cycle),
        }

        # Pre-validate all module specs & compute strict disjoint domain buckets when workers > 1
        # Under unified --time-budget / --max-wall-seconds, default to strictly equal runtime per
        # module (no hand-tuned per-module weights) so scheduler behavior is evaluated cleanly at
        # the whole-tool level without static config bias.
        explicit_weights = any(m.get("time_weight") is not None for m in module_entries)
        total_weight = (
            sum(float(m.get("time_weight") or 1.0) for m in module_entries)
            if explicit_weights
            else float(n_mods)
        )
        equal_waves = max(1, math.ceil(n_mods / float(workers)))
        bucket_span = max(8, min(18, 128 // n_mods)) if int(args.workers) > 1 else None
        prepared_jobs: list[dict] = []
        domain_buckets: dict[str, dict] = {}
        resume_root = args.resume_from.resolve() if (args.resume_from is not None and args.resume_from.is_dir()) else None

        for idx, mod_spec in enumerate(module_entries):
            mid = str(mod_spec["module_id"])
            if mid not in dispatch_table:
                parser.error(f"unsupported module_id in unified suite: {mid}")
            sub_profile_path = Path(mod_spec["profile_path"])
            if not sub_profile_path.is_absolute():
                sub_profile_path = (repo_root / sub_profile_path).resolve()
            sub_profile = json.loads(sub_profile_path.read_text(encoding="utf-8"))
            checker, runner_fn = dispatch_table[mid]
            if not checker(sub_profile):
                parser.error(f"profile {sub_profile_path} does not match module {mid}")

            if time_budget_mode and args.max_total_inputs is None:
                # Unlock profile max_inputs so continuous Depth-2/3 BFS runs for full time budget
                mod_max_inputs = 0
            else:
                mod_max_inputs = mod_spec.get("max_inputs")
                if args.max_total_inputs is not None:
                    per_mod_cap = max(1, int(args.max_total_inputs) // n_mods)
                    mod_max_inputs = per_mod_cap if mod_max_inputs is None else min(int(mod_max_inputs), per_mod_cap)

            mod_max_sec = mod_spec.get("max_seconds")
            if effective_wall_seconds is not None:
                if explicit_weights:
                    weight = float(mod_spec.get("time_weight") or 1.0)
                    scaled_total = float(effective_wall_seconds) * float(workers)
                    alloc_sec = max(5.0, scaled_total * (weight / total_weight))
                else:
                    # Strictly equal runtime per module across ceil(N / workers) parallel waves,
                    # guaranteeing every module runs the exact same duration with zero clipping.
                    alloc_sec = max(5.0, float(effective_wall_seconds) / float(equal_waves))
                if time_budget_mode:
                    mod_max_sec = min(float(effective_wall_seconds), alloc_sec)
                else:
                    mod_max_sec = alloc_sec if mod_max_sec is None else min(float(mod_max_sec), alloc_sec)

            sub_out = root / f"module-{mid}" / "cycle-0000"
            if bucket_span is not None:
                sub_dom = 100 + idx * bucket_span
                domain_buckets[mid] = {"start": sub_dom, "end": sub_dom + bucket_span - 1, "pool_size": bucket_span}
            else:
                sub_dom = int(args.domain_id) + int(mod_spec.get("domain_offset", idx * 20))
                domain_buckets[mid] = {"start": sub_dom, "pool_size": None}

            mod_resume = None
            if resume_root is not None:
                cand_ckpt = resume_root / f"module-{mid}" / "cycle-0000" / "checkpoint.json"
                if cand_ckpt.is_file():
                    mod_resume = cand_ckpt

            prepared_jobs.append({
                "idx": idx,
                "mid": mid,
                "sub_profile": sub_profile,
                "runner_fn": runner_fn,
                "sub_out": sub_out,
                "sub_dom": sub_dom,
                "domain_pool_size": bucket_span,
                "mod_max_inputs": mod_max_inputs,
                "mod_max_sec": mod_max_sec,
                "mod_resume": mod_resume,
            })

        def _exec_mod_job(job: dict) -> tuple[int, dict]:
            mod_sec = job["mod_max_sec"]
            if suite_deadline is not None and args.execute:
                rem_sec = suite_deadline - time.monotonic()
                if rem_sec <= 1.0:
                    return job["idx"], {"_skipped_deadline": True, "job": job}
                mod_sec = rem_sec if mod_sec is None else min(float(mod_sec), rem_sec)
            res = job["runner_fn"](
                job["sub_out"],
                profile=job["sub_profile"],
                cycle_id=f"{args.cycle_id}_{job['mid']}",
                run_id=f"{campaign_id}.{job['mid']}.0000",
                execute=args.execute,
                domain_id=job["sub_dom"],
                seed=0 if args.seed is None else args.seed,
                max_inputs=job["mod_max_inputs"],
                max_seconds=mod_sec,
                stop_on_candidate=bool(args.stop_on_candidate),
                stop_on_anomaly=bool(args.stop_on_anomaly),
                resume_from=job["mod_resume"],
                source_manifest=source,
                domain_pool_size=job["domain_pool_size"],
            )
            return job["idx"], res

        raw_job_results: dict[int, dict] = {}
        worker_schedule: list[list[dict]] = []
        if workers <= 1:
            worker_schedule = [[
                {"module_id": j["mid"], "allocated_sec": j["mod_max_sec"]} for j in prepared_jobs
            ]]
            for job in prepared_jobs:
                if suite_deadline is not None and args.execute and time.monotonic() >= suite_deadline:
                    break
                j_idx, j_res = _exec_mod_job(job)
                if not j_res.get("_skipped_deadline"):
                    raw_job_results[j_idx] = j_res
        else:
            planned_bins = plan_parallel_worker_bins(prepared_jobs, workers)
            worker_schedule = [
                [{"module_id": j["mid"], "allocated_sec": j["mod_max_sec"]} for j in b]
                for b in planned_bins
            ]

            def _exec_worker_bin(bin_jobs: list[dict]) -> list[tuple[int, dict]]:
                out_list: list[tuple[int, dict]] = []
                for job in bin_jobs:
                    if suite_deadline is not None and args.execute and time.monotonic() >= suite_deadline:
                        break
                    j_idx, j_res = _exec_mod_job(job)
                    if not j_res.get("_skipped_deadline"):
                        out_list.append((j_idx, j_res))
                return out_list

            with concurrent.futures.ThreadPoolExecutor(max_workers=len(planned_bins)) as pool:
                futs = [pool.submit(_exec_worker_bin, b) for b in planned_bins]
                for fut in concurrent.futures.as_completed(futs):
                    for j_idx, j_res in fut.result():
                        raw_job_results[j_idx] = j_res

        module_cycles = []
        module_tax_reports = {}
        global_formal_candidates = []
        global_diff_candidates = []
        total_selected = 0
        total_formal_root_causes = 0

        # Preserve prior formal candidates on unified --resume-from for cumulative root-cause rollup
        if resume_root is not None:
            prior_cand_p = resume_root / "global_candidate_summary.json"
            if prior_cand_p.is_file():
                prior_cand = json.loads(prior_cand_p.read_text(encoding="utf-8"))
                global_formal_candidates.extend(prior_cand.get("formal_candidates") or [])

        for job in prepared_jobs:
            idx = job["idx"]
            if idx not in raw_job_results:
                continue
            mid = job["mid"]
            sub_profile = job["sub_profile"]
            sub_out = job["sub_out"]
            res = raw_job_results[idx]

            total_selected += int(res["budget"]["selected"])
            total_formal_root_causes += int(res.get("formal_root_cause_count", 0))

            tax_path = Path(res["taxonomy_coverage_path"])
            if tax_path.is_file():
                module_tax_reports[mid] = json.loads(tax_path.read_text(encoding="utf-8"))

            led_path = Path(res["candidate_ledger_path"])
            if led_path.is_file():
                led_data = json.loads(led_path.read_text(encoding="utf-8"))
                global_formal_candidates.extend(led_data.get("formal_candidates") or [])
                global_diff_candidates.extend(led_data.get("differential_candidates") or [])

            module_cycles.append({
                "index": idx,
                "module_id": mid,
                "profile_id": sub_profile.get("profile_id"),
                "output_dir": str(sub_out),
                "run_id": res["run_id"],
                "stop_reason": res.get("stop_reason"),
                "selected": res["budget"]["selected"],
                "executed": res["budget"]["executed"],
                "formal_root_cause_count": res.get("formal_root_cause_count", 0),
                "candidate_count": res.get("candidate_count", 0),
                "taxonomy_coverage": res.get("taxonomy_coverage"),
                "candidate_ledger_path": res.get("candidate_ledger_path"),
                "taxonomy_coverage_path": res.get("taxonomy_coverage_path"),
            })

        suite_wall_elapsed = round(time.monotonic() - suite_started, 4)

        global_rollup = compute_global_taxonomy_rollup(
            module_tax_reports,
            scope="executed" if args.execute else "planned",
        )
        rollup_path = root / "global_taxonomy_rollup.json"
        _atomic_json(rollup_path, global_rollup)

        cand_summary = {
            "schema": "r2f.global-candidate-summary/v1",
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "execute": bool(args.execute),
            "total_formal_root_cause_count": len(global_formal_candidates),
            "total_differential_group_count": len(global_diff_candidates),
            "by_module": {
                c["module_id"]: {
                    "formal_root_cause_count": c["formal_root_cause_count"],
                    "candidate_count": c["candidate_count"],
                    "candidate_ledger_path": c["candidate_ledger_path"],
                }
                for c in module_cycles
            },
            "formal_candidates": global_formal_candidates,
            "differential_candidates": global_diff_candidates,
        }
        cand_summary_path = root / "global_candidate_summary.json"
        _atomic_json(cand_summary_path, cand_summary)

        global_root_cause_summary = aggregate_global_root_causes(
            global_formal_candidates,
            campaign_id=campaign_id,
            profile_id=profile.get("profile_id"),
        )
        root_cause_summary_path = root / "global_root_cause_summary.json"
        _atomic_json(root_cause_summary_path, global_root_cause_summary)

        discovery_curve = build_discovery_curve(
            module_cycles,
            execute=bool(args.execute),
            wall_elapsed_sec=suite_wall_elapsed,
            parallel_workers=workers,
        )
        discovery_curve_path = root / "discovery_curve.json"
        _atomic_json(discovery_curve_path, discovery_curve)

        pipeline_audit = build_pipeline_audit(
            module_cycles,
            global_rollup,
            cand_summary,
            global_root_cause_summary=global_root_cause_summary,
            execute=bool(args.execute),
        )
        pipeline_audit_path = root / "pipeline_audit.json"
        _atomic_json(pipeline_audit_path, pipeline_audit)
        pipeline_audit_md_path = root / "pipeline_audit.md"
        pipeline_audit_md_path.write_text(
            render_pipeline_audit_markdown(pipeline_audit),
            encoding="utf-8",
        )

        suite_stop = "execute_false_planned_only" if not args.execute else "suite_completed"
        suite_mod_label = "unified_" + "_".join(c["module_id"] for c in module_cycles) if module_cycles else "unified_suite"
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1",
            "module_id": suite_mod_label,
            "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "cycle_id": args.cycle_id,
            "source_manifest": source,
            "execute": bool(args.execute),
            "workers": int(args.workers),
            "effective_workers": workers,
            "time_budget_mode": time_budget_mode,
            "wall_elapsed_sec": suite_wall_elapsed,
            "domain_buckets": domain_buckets,
            "worker_schedule": worker_schedule,
            "status": "stopped",
            "stop_reason": suite_stop,
            "total_selected": total_selected,
            "formal_root_cause_count": total_formal_root_causes,
            "deduplicated_root_cause_count": int(
                global_root_cause_summary.get("deduplicated_root_cause_count", 0)
            ),
            "overall_pipeline_healthy": bool(pipeline_audit.get("overall_pipeline_healthy")),
            "global_taxonomy_rollup": global_rollup,
            "global_taxonomy_rollup_path": str(rollup_path),
            "global_candidate_summary_path": str(cand_summary_path),
            "global_root_cause_summary_path": str(root_cause_summary_path),
            "discovery_curve_path": str(discovery_curve_path),
            "pipeline_audit_path": str(pipeline_audit_path),
            "pipeline_audit_md_path": str(pipeline_audit_md_path),
            "cycles": module_cycles,
            "final_cycle": module_cycles[-1] if module_cycles else None,
        }
        _atomic_json(root / "campaign-journal.json", summary)
        print(json.dumps({
            key: summary[key]
            for key in (
                "stop_reason",
                "workers",
                "wall_elapsed_sec",
                "total_selected",
                "formal_root_cause_count",
                "deduplicated_root_cause_count",
                "overall_pipeline_healthy",
                "global_taxonomy_rollup",
                "global_root_cause_summary_path",
                "discovery_curve_path",
                "pipeline_audit_path",
                "output_root",
            )
        }, indent=2))
        return 0

    single_mod_dispatch = [
        ("s2", is_s2_profile, run_s2_cycle),
        ("s4", is_s4_profile, run_s4_cycle),
        ("s6", is_s6_profile, run_s6_cycle),
        ("s8", is_s8_profile, run_s8_cycle),
        ("s1", is_s1_disc_profile, run_s1_disc_cycle),
        ("s3", is_s3_profile, run_s3_cycle),
        ("s5", is_s5_profile, run_s5_cycle),
    ]
    for mod_id, checker_fn, runner_fn in single_mod_dispatch:
        if not checker_fn(profile):
            continue
        root = args.output_root.resolve()
        if root.exists() and any(root.iterdir()):
            parser.error("output root must be new or empty: " + str(root))
        root.mkdir(parents=True, exist_ok=True)
        campaign_id = "fuzz-" + uuid.uuid4().hex
        n_cycles = int(args.max_cycles) if args.execute else 1
        started_single = time.monotonic()
        deadline_single = (
            None if effective_wall_seconds is None else (started_single + float(effective_wall_seconds))
        )
        single_max_inputs = 0 if (time_budget_mode and args.max_total_inputs is None) else args.max_total_inputs
        cycles_out = []
        prev_ckpt = args.resume_from
        last_result = None
        total_sel = 0
        total_cands = 0

        for cidx in range(n_cycles):
            rem_sec = None
            if deadline_single is not None:
                rem_sec = deadline_single - time.monotonic()
                if args.execute and rem_sec <= 1.0 and cidx > 0:
                    break
            out = root / f"cycle-{cidx:04d}"
            c_seed = (0 if args.seed is None else args.seed) + cidx
            result = runner_fn(
                out,
                profile=profile,
                cycle_id=args.cycle_id if cidx == 0 else f"{args.cycle_id}_c{cidx}",
                run_id=f"{campaign_id}.{cidx:04d}",
                execute=args.execute,
                domain_id=args.domain_id,
                seed=c_seed,
                max_inputs=single_max_inputs,
                max_seconds=rem_sec,
                stop_on_candidate=bool(args.stop_on_candidate),
                stop_on_anomaly=bool(args.stop_on_anomaly),
                resume_from=prev_ckpt,
                source_manifest=source,
            )
            last_result = result
            total_sel += int(result["budget"]["selected"])
            total_cands += int(result.get("candidate_count", 0))
            cycle = {
                "index": cidx,
                "output_dir": str(out),
                "run_id": result["run_id"],
                "profile_id": result.get("profile_id"),
                "module_id": mod_id,
                "stop_reason": result.get("stop_reason"),
                "formal_root_cause_count": result.get("formal_root_cause_count", 0),
                "provisional_count": result.get("provisional_count", 0),
                "candidate_count": result.get("candidate_count", 0),
                "differential_count": result.get("differential_count", 0),
                "taxonomy_coverage": result.get("taxonomy_coverage"),
                "abort": None,
                "selected": result["budget"]["selected"],
                "actual": result["budget"]["actual"],
                "executed": result["budget"]["executed"],
            }
            if "candidate_stop" in result:
                cycle["candidate_stop"] = result.get("candidate_stop")
            cycles_out.append(cycle)
            ckpt_p = result.get("checkpoint_path")
            if ckpt_p and Path(str(ckpt_p)).is_file():
                prev_ckpt = Path(str(ckpt_p))
            if result.get("stop_reason") in ("candidate_found", "anomaly_found", "wall_clock_cap_reached"):
                break

        assert last_result is not None
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1",
            "module_id": mod_id,
            "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "cycle_id": args.cycle_id,
            "source_manifest": source,
            "execute": bool(args.execute),
            "time_budget_mode": time_budget_mode,
            "status": "stopped",
            "stop_reason": last_result.get("stop_reason"),
            "total_selected": total_sel,
            "formal_root_cause_count": last_result.get("formal_root_cause_count", 0),
            "taxonomy_coverage": last_result.get("taxonomy_coverage"),
            "taxonomy_coverage_path": last_result.get("taxonomy_coverage_path"),
            "checkpoint_path": last_result.get("checkpoint_path"),
            "cycles": cycles_out,
            "final_cycle": cycles_out[-1],
            "candidate_ledger_path": last_result.get("candidate_ledger_path"),
        }
        _atomic_json(root / "campaign-journal.json", summary)
        print(json.dumps({key: summary[key] for key in
                          ("stop_reason", "total_selected", "formal_root_cause_count", "taxonomy_coverage", "cycles", "output_root")}, indent=2))
        if not args.execute:
            return 0
        return 0 if total_cands > 0 else 1

    if is_s1_cross_rmw_profile(profile):
        root = args.output_root.resolve()
        if root.exists() and any(root.iterdir()):
            parser.error("output root must be new or empty: " + str(root))
        root.mkdir(parents=True, exist_ok=True)
        campaign_id = "fuzz-" + uuid.uuid4().hex
        out = root / "cycle-0000"
        result = run_s1_cross_rmw_cycle(
            out,
            profile=profile,
            cycle_id=args.cycle_id,
            run_id=f"{campaign_id}.0000",
            execute=args.execute,
            domain_id=args.domain_id,
            source_manifest=source,
        )
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1",
            "module_id": "s1",
            "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "cycle_id": args.cycle_id,
            "execute": bool(args.execute),
            "status": "stopped",
            "stop_reason": result.get("stop_reason"),
            "total_selected": result["budget"]["selected"],
            "cycles": [result],
            "taxonomy_coverage_path": result.get("taxonomy_coverage_path"),
            "candidate_ledger_path": result.get("candidate_ledger_path"),
        }
        _atomic_json(root / "campaign-journal.json", summary)
        print(json.dumps({key: summary[key] for key in
                          ("stop_reason", "total_selected", "output_root")}, indent=2))
        return 0

    try:
        policy = candidate_policy(profile, confirm_repeats=args.confirm_repeats,
                                  stop_on_candidate=args.stop_on_candidate or None)
    except ValueError as exc:
        parser.error(str(exc))
    stop_on_anomaly = bool(args.stop_on_anomaly)
    scheduler_policy = args.scheduler_policy
    if scheduler_policy is None:
        scheduler_policy = profile.get("scheduler_policy",
                                       "bfs" if "search" in profile else None)

    root = args.output_root.resolve()
    if root.exists() and any(root.iterdir()):
        parser.error("output root must be new or empty: " + str(root))
    root.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    dispatch_deadline_monotonic = (None if args.max_wall_seconds is None else
                                   started + args.max_wall_seconds)
    campaign_id = "fuzz-" + uuid.uuid4().hex
    resume_path = args.resume_from
    total_inputs = 0
    cycles = []
    stop_reason = None
    active_cycle = None
    error_record = None
    last_checkpoint = str(resume_path.resolve()) if resume_path is not None else None

    def persist_journal(status):
        active_checkpoint = (Path(active_cycle["output_dir"]) / "checkpoint.json"
                             if active_cycle is not None else None)
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1", "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"), "cycle_id": args.cycle_id,
            "source_manifest": source, "execute": bool(args.execute),
            "status": status, "stop_reason": stop_reason,
            "candidate_policy": policy, "stop_on_anomaly": stop_on_anomaly,
            "limits": {"max_cycles": args.max_cycles,
                       "max_total_inputs": args.max_total_inputs,
                       "max_wall_seconds": args.max_wall_seconds},
            "total_selected": total_inputs, "cycles": cycles,
            "final_cycle": cycles[-1] if cycles else None,
            "active_cycle": active_cycle,
            # Persist intent before dispatch. Never fall back to an older
            # completed checkpoint if a hard kill interrupts this attempt.
            "resume_checkpoint": (str(active_checkpoint) if active_checkpoint is not None
                                  else last_checkpoint),
            "error": error_record,
            "scope": ("bounded batches with cumulative checkpoint accounting; "
                      "active submitted attempts require canonical recovery checks; "
                      "in-flight runtime/cleanup may exceed the cooperative wall cap; "
                      "no execution, finding or maturity credit from planning/fixtures"),
        }
        _atomic_json(root / "campaign-journal.json", summary)
        return summary

    persist_journal("running")
    try:
        for index in range(args.max_cycles):
            if args.max_wall_seconds is not None and time.monotonic() - started >= args.max_wall_seconds:
                stop_reason = "wall_clock_cap_reached"
                break
            if args.max_total_inputs is not None and total_inputs >= args.max_total_inputs:
                stop_reason = "total_input_cap_reached"
                break
            out = root / f"cycle-{index:04d}"
            if out.exists() and any(out.iterdir()):
                parser.error("cycle output directory is not empty: " + str(out))
            active_cycle = {"index": index, "output_dir": str(out),
                            "run_id": f"{campaign_id}.{index:04d}"}
            persist_journal("running")
            if resume_path is not None:
                restored = load_checkpoint(resume_path, profile=profile, cycle_id=args.cycle_id,
                                           source_manifest=source, output_dir=out)
                corpus, feedback, scheduler, continuation = (restored[key] for key in
                    ("corpus", "feedback", "scheduler", "continuation"))
                if scheduler_policy is not None and scheduler_policy != scheduler.policy:
                    parser.error("scheduler policy cannot change on resume")
            else:
                corpus = corpus_from_profile(profile, cycle_id=args.cycle_id)
                feedback = FeedbackLog()
                scheduler = _scheduler(profile, args.cycle_id, source, corpus, feedback,
                                       scheduler_policy, args.seed)
                continuation = None
            previous = (continuation or {}).get("budget", {})
            total_inputs = previous.get("selected", 0)
            pending = (continuation or {}).get("pending_selection")
            if args.max_total_inputs is not None and (
                    total_inputs > args.max_total_inputs
                    or (total_inputs == args.max_total_inputs and pending is None)):
                active_cycle = None
                stop_reason = "total_input_cap_reached"
                break
            hook = make_checkpoint_hook(out, profile=profile, cycle_id=args.cycle_id,
                                        source_manifest=source, continuation=continuation)
            # Runner budgets remain cumulative across checkpoints. Give this
            # batch one profile-sized allowance, clipped by the campaign cap.
            cumulative_cap = (previous.get("selected", 0)
                              + profile.get("budget", {}).get("max_inputs", 1))
            if args.max_total_inputs is not None:
                cumulative_cap = min(cumulative_cap, args.max_total_inputs)
            batch_seconds = profile.get("budget", {}).get("max_seconds")
            cumulative_seconds = (None if batch_seconds is None else
                                  previous.get("elapsed_sec", 0.0) + batch_seconds)
            if args.max_wall_seconds is not None:
                remaining = args.max_wall_seconds - (time.monotonic() - started)
                if remaining <= 0:
                    active_cycle = None
                    stop_reason = "wall_clock_cap_reached"
                    break
                wall_deadline = previous.get("elapsed_sec", 0.0) + remaining
                cumulative_seconds = (wall_deadline if cumulative_seconds is None else
                                      min(cumulative_seconds, wall_deadline))
            runtime = runtime_for_boundary(args.runtime_boundary) if args.execute else None
            result = run_exploratory_cycle(
                out, corpus=corpus, feedback=feedback, scheduler=scheduler, profile=profile,
                execute=args.execute, runtime=runtime, continuation=continuation,
                checkpoint_hook=hook, run_id=f"{campaign_id}.{index:04d}", max_inputs=cumulative_cap,
                max_seconds=cumulative_seconds,
                dispatch_deadline_monotonic=dispatch_deadline_monotonic,
                expected_source_manifest=source,
                domain_id=args.domain_id, runtime_boundary=args.runtime_boundary,
                stop_on_candidate=policy["stop_on_candidate"],
                stop_on_anomaly=stop_on_anomaly,
                candidate_confirm_repeats=policy["confirm_repeats"])
            cycle = {"index": index, "output_dir": str(out),
                     "run_id": result["run_id"],
                     "profile_id": result.get("profile_id"),
                     "stop_reason": result.get("stop_reason"),
                     "candidate_stop": result.get("candidate_stop"),
                     "abort": result.get("abort"),
                     "selected": result["budget"]["selected"],
                     "actual": result["budget"]["actual"],
                     "executed": result["budget"]["executed"]}
            cycles.append(cycle)
            total_inputs = result["budget"]["selected"]
            resume_path = out / "checkpoint.json"
            last_checkpoint = str(resume_path)
            active_cycle = None
            persist_journal("running")
            if result.get("abort") is not None:
                stop_reason = "aborted:" + str(result["abort"].get("reason_code"))
                break
            if result.get("candidate_stop") is not None:
                stop_reason = result["candidate_stop"]["stop_reason"]
                break
            if not args.execute:
                stop_reason = "execute_false_planned_only"
                break
            if args.max_wall_seconds is not None and time.monotonic() - started >= args.max_wall_seconds:
                stop_reason = "wall_clock_cap_reached"
                break
            if args.max_total_inputs is not None and total_inputs >= args.max_total_inputs:
                stop_reason = "total_input_cap_reached"
                break
            if result.get("stop_reason") not in {"max_inputs_reached", "cycle_deadline_reached"}:
                stop_reason = result.get("stop_reason") or "no_progress"
                break
            if total_inputs == previous.get("selected", 0) and not result["cycle_budget"]["attempted"]:
                stop_reason = "no_progress"
                break
        else:
            stop_reason = "max_cycles_reached"
    except BaseException as exc:
        interrupted = isinstance(exc, KeyboardInterrupt)
        source_changed = isinstance(exc, ValueError) and str(exc) == "expected_source_manifest_mismatch"
        stop_reason = ("aborted:source_repo_HEAD_or_behavior_tree_changed" if source_changed else
                       "interrupted" if interrupted else "driver_error")
        error_record = {"type": type(exc).__name__, "detail": str(exc)}
        try:
            persist_journal("aborted" if source_changed else
                            "interrupted" if interrupted else "failed")
        except OSError as journal_error:
            print(f"could not persist interruption/error journal: {journal_error}", file=sys.stderr)
        if not source_changed:
            raise

    # Emit S1 taxonomy coverage ledger alongside the campaign journal.
    s1_profile_cov = compute_taxonomy_coverage(
        "s1",
        infer_s1_capabilities(profile),
        scope="executed_profile" if args.execute else "planned_profile",
    )
    s1_catalog_cov = compute_taxonomy_coverage(
        "s1",
        infer_s1_capabilities(include_registered_catalog=True),
        scope="registered_catalog",
    )
    _atomic_json(
        root / "taxonomy_coverage.json",
        {"profile": s1_profile_cov, "registered_catalog": s1_catalog_cov},
    )

    summary = persist_journal("aborted" if str(stop_reason).startswith("aborted:") else "stopped")
    print(json.dumps({key: summary[key] for key in
                      ("stop_reason", "total_selected", "cycles", "output_root")}, indent=2))
    if summary["status"] == "aborted":
        return 1
    if not args.execute:
        return 0
    # Nonzero means "ran to a cap without a finding", so a shell loop can keep
    # going; only a named anomaly/candidate is a successful stop.
    return 0 if stop_reason in {"candidate_found", "anomaly_found"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
