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
from r2f.core.taxonomy import compute_taxonomy_coverage, infer_s1_capabilities
from r2f.modules.s1.cross_rmw_discovery import (
    is_s1_cross_rmw_profile,
    run_s1_cross_rmw_cycle,
)
from r2f.modules.s1.discovery_fuzz import is_s1_disc_profile, run_s1_disc_cycle
from r2f.modules.s3.runner import is_s3_profile, run_s3_cycle
from r2f.modules.s5.runner import is_s5_profile, run_s5_cycle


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

    profile = json.loads(args.exploratory_profile.read_text())
    if profile.get("allow_dirty_explore") or (
        profile.get("campaign_kind") == "exploratory"
        and (args.explore_light or str(profile.get("profile_id", "")).endswith("-explore"))
    ):
        os.environ["R2F_EXPLORATORY_ALLOW_DIRTY"] = "1"
    source = source_manifest(Path(__file__).resolve().parents[1])

    if is_s1_disc_profile(profile):
        root = args.output_root.resolve()
        if root.exists() and any(root.iterdir()):
            parser.error("output root must be new or empty: " + str(root))
        root.mkdir(parents=True, exist_ok=True)
        campaign_id = "fuzz-" + uuid.uuid4().hex
        out = root / "cycle-0000"
        result = run_s1_disc_cycle(
            out,
            profile=profile,
            cycle_id=args.cycle_id,
            run_id=f"{campaign_id}.0000",
            execute=args.execute,
            domain_id=args.domain_id,
            seed=0 if args.seed is None else args.seed,
            max_inputs=args.max_total_inputs,
            max_seconds=args.max_wall_seconds,
            stop_on_candidate=bool(args.stop_on_candidate),
            stop_on_anomaly=bool(args.stop_on_anomaly),
            resume_from=args.resume_from,
            source_manifest=source,
        )
        cycle = {
            "index": 0,
            "output_dir": str(out),
            "run_id": result["run_id"],
            "profile_id": result.get("profile_id"),
            "module_id": "s1",
            "stop_reason": result.get("stop_reason"),
            "formal_root_cause_count": result.get("formal_root_cause_count", 0),
            "candidate_count": result.get("candidate_count", 0),
            "differential_count": result.get("differential_count", 0),
            "taxonomy_coverage": result.get("taxonomy_coverage"),
            "abort": None,
            "selected": result["budget"]["selected"],
            "actual": result["budget"]["actual"],
            "executed": result["budget"]["executed"],
        }
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1",
            "module_id": "s1",
            "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "cycle_id": args.cycle_id,
            "source_manifest": source,
            "execute": bool(args.execute),
            "status": "stopped",
            "stop_reason": result.get("stop_reason"),
            "total_selected": result["budget"]["selected"],
            "formal_root_cause_count": result.get("formal_root_cause_count", 0),
            "taxonomy_coverage": result.get("taxonomy_coverage"),
            "taxonomy_coverage_path": result.get("taxonomy_coverage_path"),
            "checkpoint_path": result.get("checkpoint_path"),
            "cycles": [cycle],
            "final_cycle": cycle,
            "candidate_ledger_path": result.get("candidate_ledger_path"),
        }
        _atomic_json(root / "campaign-journal.json", summary)
        print(json.dumps({key: summary[key] for key in
                          ("stop_reason", "total_selected", "formal_root_cause_count", "taxonomy_coverage", "cycles", "output_root")}, indent=2))
        if not args.execute:
            return 0
        return 0 if result.get("candidate_count", 0) > 0 else 1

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

    if is_s3_profile(profile):
        root = args.output_root.resolve()
        if root.exists() and any(root.iterdir()):
            parser.error("output root must be new or empty: " + str(root))
        root.mkdir(parents=True, exist_ok=True)
        campaign_id = "fuzz-" + uuid.uuid4().hex
        out = root / "cycle-0000"
        result = run_s3_cycle(
            out,
            profile=profile,
            cycle_id=args.cycle_id,
            run_id=f"{campaign_id}.0000",
            execute=args.execute,
            domain_id=args.domain_id,
            seed=0 if args.seed is None else args.seed,
            max_inputs=args.max_total_inputs,
            max_seconds=args.max_wall_seconds,
            stop_on_candidate=bool(args.stop_on_candidate),
            stop_on_anomaly=bool(args.stop_on_anomaly),
            resume_from=args.resume_from,
            source_manifest=source,
        )
        cycle = {
            "index": 0,
            "output_dir": str(out),
            "run_id": result["run_id"],
            "profile_id": result.get("profile_id"),
            "module_id": "s3",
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
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1",
            "module_id": "s3",
            "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "cycle_id": args.cycle_id,
            "source_manifest": source,
            "execute": bool(args.execute),
            "status": "stopped",
            "stop_reason": result.get("stop_reason"),
            "total_selected": result["budget"]["selected"],
            "formal_root_cause_count": result.get("formal_root_cause_count", 0),
            "taxonomy_coverage": result.get("taxonomy_coverage"),
            "taxonomy_coverage_path": result.get("taxonomy_coverage_path"),
            "checkpoint_path": result.get("checkpoint_path"),
            "cycles": [cycle],
            "final_cycle": cycle,
            "candidate_ledger_path": result.get("candidate_ledger_path"),
        }
        _atomic_json(root / "campaign-journal.json", summary)
        print(json.dumps({key: summary[key] for key in
                          ("stop_reason", "total_selected", "formal_root_cause_count", "taxonomy_coverage", "cycles", "output_root")}, indent=2))
        if not args.execute:
            return 0
        return 0 if result.get("candidate_count", 0) > 0 else 1

    if is_s5_profile(profile):
        root = args.output_root.resolve()
        if root.exists() and any(root.iterdir()):
            parser.error("output root must be new or empty: " + str(root))
        root.mkdir(parents=True, exist_ok=True)
        campaign_id = "fuzz-" + uuid.uuid4().hex
        out = root / "cycle-0000"
        result = run_s5_cycle(
            out,
            profile=profile,
            cycle_id=args.cycle_id,
            run_id=f"{campaign_id}.0000",
            execute=args.execute,
            domain_id=args.domain_id,
            seed=0 if args.seed is None else args.seed,
            max_inputs=args.max_total_inputs,
            max_seconds=args.max_wall_seconds,
            stop_on_candidate=bool(args.stop_on_candidate),
            stop_on_anomaly=bool(args.stop_on_anomaly),
            resume_from=args.resume_from,
            source_manifest=source,
        )
        cycle = {
            "index": 0,
            "output_dir": str(out),
            "run_id": result["run_id"],
            "profile_id": result.get("profile_id"),
            "module_id": "s5",
            "stop_reason": result.get("stop_reason"),
            "candidate_stop": result.get("candidate_stop"),
            "formal_root_cause_count": result.get("formal_root_cause_count", 0),
            "candidate_count": result.get("candidate_count", 0),
            "differential_count": result.get("differential_count", 0),
            "taxonomy_coverage": result.get("taxonomy_coverage"),
            "abort": None,
            "selected": result["budget"]["selected"],
            "actual": result["budget"]["actual"],
            "executed": result["budget"]["executed"],
        }
        summary = {
            "schema": "r2f.fuzz-campaign-driver/v1",
            "module_id": "s5",
            "output_root": str(root),
            "campaign_id": campaign_id,
            "profile_id": profile.get("profile_id"),
            "cycle_id": args.cycle_id,
            "source_manifest": source,
            "execute": bool(args.execute),
            "status": "stopped",
            "stop_reason": result.get("stop_reason"),
            "total_selected": result["budget"]["selected"],
            "formal_root_cause_count": result.get("formal_root_cause_count", 0),
            "taxonomy_coverage": result.get("taxonomy_coverage"),
            "taxonomy_coverage_path": result.get("taxonomy_coverage_path"),
            "checkpoint_path": result.get("checkpoint_path"),
            "cycles": [cycle],
            "final_cycle": cycle,
            "candidate_ledger_path": result.get("candidate_ledger_path"),
        }
        _atomic_json(root / "campaign-journal.json", summary)
        print(json.dumps({key: summary[key] for key in
                          ("stop_reason", "total_selected", "formal_root_cause_count", "taxonomy_coverage", "cycles", "output_root")}, indent=2))
        if not args.execute:
            return 0
        return 0 if result.get("candidate_count", 0) > 0 else 1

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
