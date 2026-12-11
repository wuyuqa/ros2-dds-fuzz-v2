"""Unified S3_RTPS_DELIVERY_TEMPORAL continuous runner (Depth-1 BFS -> Depth-2+ evolution),
auto-control isolation check, checkpoint/resume, ArtifactDiet, Taxonomy coverage, and replay.
"""

from __future__ import annotations

import hashlib
import json
import random
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

from r2f.core.bfs_frontier import FrontierBFSScheduler, allocate_domain_in_bucket
from r2f.core.pipeline import (
    ArtifactDiet,
    UnifiedCandidateLedger,
    make_candidate_key,
)
from r2f.core.registry import Registry
from r2f.core.scenario import compile_scenario
from r2f.core.taxonomy import compute_taxonomy_coverage

from .module import register as register_s3
from .mutators import S3_BFS_PRIMITIVES, S3_OPERATORS, generate_s3_evolved_case, get_s3_operator
from .oracles import (
    RULE_CROSS_RMW_DIFF,
    RULE_ENDPOINT_HANG,
    derive_s3_candidate_key,
    evaluate_s3_cross_rmw_differential,
)

S3_PROFILE_SCHEMA = "r2f.s3-fuzz-profile/v1"
S3_CAPSULE_SCHEMA = "r2f.s3-delivery-capsule/v1"
S3_REPLAY_SCHEMA = "r2f.s3-delivery-replay/v1"
S3_CHECKPOINT_SCHEMA = "r2f.s3-checkpoint/v1"


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_s3_profile(profile: Mapping[str, Any]) -> bool:
    return profile.get("schema_version") == S3_PROFILE_SCHEMA


def is_s3_capsule(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S3_CAPSULE_SCHEMA


def is_s3_replay_report(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S3_REPLAY_SCHEMA


def build_s3_plan(profile: Mapping[str, Any], *, seed: int = 0) -> list[dict[str, Any]]:
    """Expand an S3 profile into an ordered Depth-1 BFS plan across RMWs."""
    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    operators = list(profile.get("operators") or sorted(S3_OPERATORS.keys()))
    max_inputs = profile.get("budget", {}).get("max_inputs")

    cases: list[dict[str, Any]] = []
    idx = 0
    for op_id in operators:
        op = get_s3_operator(op_id)
        for rmw in rmws:
            cases.append({
                "case_index": idx,
                "depth": 1,
                "operator_id": op.operator_id,
                "operator_chain": op.operator_id,
                "family": op.family,
                "capabilities": list(op.capabilities),
                "target_id": op.target_id,
                "target_direction": op.target_direction,
                "rmw": rmw,
                "reliability": op.reliability,
                "seed": seed,
            })
            idx += 1
            if max_inputs is not None and len(cases) >= int(max_inputs):
                return cases
    return cases


def _apply_diet(raw_path: Path, raw_data: Mapping[str, Any], *, keep_full: bool) -> str:
    slim = ArtifactDiet.apply(raw_data, keep_full=keep_full)
    raw_bytes = (json.dumps(slim, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    raw_path.write_bytes(raw_bytes)
    return hashlib.sha256(raw_bytes).hexdigest()


def run_s3_cycle(
    output_dir: Path,
    *,
    profile: Mapping[str, Any],
    cycle_id: str,
    run_id: str,
    execute: bool = False,
    domain_id: int = 173,
    seed: int = 0,
    max_inputs: int | None = None,
    max_seconds: float | None = None,
    stop_on_candidate: bool = False,
    stop_on_anomaly: bool = False,
    resume_from: Path | None = None,
    source_manifest: Mapping[str, Any] | None = None,
    domain_pool_size: int | None = None,
    carrier=None,
) -> dict[str, Any]:
    """Execute or plan an S3 RTPS delivery/temporal fuzzing cycle."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s3(registry, carrier=carrier)

    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    depth1_plan = build_s3_plan(profile, seed=seed)
    continuous_evolution = bool(profile.get("continuous_evolution", False))
    artifact_diet_enabled = bool(profile.get("artifact_diet", True))
    auto_control_check = bool(profile.get("auto_control_check", True))
    checkpoint_every = max(1, int(profile.get("checkpoint_every", 5)))
    malloc_perturb = profile.get("runtime", {}).get("malloc_perturb")

    profile_max = profile.get("budget", {}).get("max_inputs")
    if max_inputs is not None and int(max_inputs) <= 0 and continuous_evolution:
        effective_max: int | None = None
    else:
        effective_max = (
            int(max_inputs)
            if max_inputs is not None
            else (int(profile_max) if profile_max is not None else len(depth1_plan))
        )
    if not continuous_evolution and effective_max is not None:
        depth1_plan = depth1_plan[:effective_max]

    sub_duration = float(profile.get("runtime", {}).get("sub_duration_sec", 3.6))
    ros_setup = str(profile.get("runtime", {}).get("ros_setup", "/opt/ros/jazzy/setup.bash"))

    completed_d1: set[int] = set()
    evo_idx = 0
    executed_caps: set[str] = set()
    known_coarse_keys: set[str] = set()
    bfs = FrontierBFSScheduler(S3_BFS_PRIMITIVES, rmws, max_depth=3)
    if resume_from is not None and Path(resume_from).is_file():
        ckpt = json.loads(Path(resume_from).read_text(encoding="utf-8"))
        if ckpt.get("schema") == S3_CHECKPOINT_SCHEMA:
            completed_d1 = set(int(i) for i in ckpt.get("completed_depth1_indices", []))
            evo_idx = int(ckpt.get("next_evolution_index", 0))
            executed_caps.update(ckpt.get("covered_capabilities", []))
            known_coarse_keys.update(str(k) for k in (ckpt.get("known_coarse_keys") or []))
            bfs.load_checkpoint(ckpt.get("bfs_state"))

    rng = random.Random(int(seed) + 3331)
    if bfs.seen_count == 0:
        for _ in range(evo_idx):
            generate_s3_evolved_case(rng, evolution_index=0, rmws=rmws, seed=seed)

    ledger = UnifiedCandidateLedger(
        module_id="s3",
        run_id=run_id,
        cycle_id=cycle_id,
        profile_id=profile.get("profile_id"),
    )

    started = time.monotonic()
    executed_results: list[dict[str, Any]] = []
    stop_reason = "execute_false_planned_only" if not execute else "plan_exhausted"
    d1_done = 0
    d2_done = 0
    d3_done = 0

    def _save_ckpt(label: str) -> None:
        _atomic_json(out / "checkpoint.json", {
            "schema": S3_CHECKPOINT_SCHEMA,
            "run_id": run_id,
            "cycle_id": cycle_id,
            "profile_id": profile.get("profile_id"),
            "seed": seed,
            "status": label,
            "completed_depth1_indices": sorted(completed_d1),
            "next_evolution_index": evo_idx,
            "executed_count": len(executed_results),
            "formal_root_cause_count": ledger.formal_root_cause_count,
            "covered_capabilities": sorted(executed_caps),
            "known_coarse_keys": sorted(known_coarse_keys),
            "bfs_state": bfs.to_checkpoint(),
            "elapsed_sec": round(time.monotonic() - started, 4),
        })

    def _next_item(gidx: int) -> dict[str, Any] | None:
        nonlocal evo_idx
        for i, item in enumerate(depth1_plan):
            if i not in completed_d1:
                completed_d1.add(i)
                return {**item, "case_index": gidx}
        if continuous_evolution:
            fc = bfs.next_candidate()
            evo = generate_s3_evolved_case(
                rng,
                evolution_index=evo_idx,
                rmws=rmws,
                seed=seed,
                bfs_ops=fc.ops if fc is not None else None,
                rmw_override=fc.rmw if fc is not None else None,
                depth_override=fc.depth if fc is not None else None,
            )
            if fc is not None:
                evo["_bfs_ops"] = list(fc.ops)
            evo_idx += 1
            return {**evo, "case_index": gidx}
        return None

    if execute:
        gidx = 0
        while True:
            if effective_max is not None and len(executed_results) >= effective_max:
                stop_reason = "max_inputs_reached" if continuous_evolution else "plan_exhausted"
                break
            if max_seconds is not None and (time.monotonic() - started) >= float(max_seconds):
                stop_reason = "wall_clock_cap_reached"
                break

            item = _next_item(gidx)
            if item is None:
                stop_reason = "plan_exhausted"
                break

            target_id = item["target_id"]
            target = registry.get_target(target_id)
            services = registry.get_services(target_id)

            safe_cycle = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in cycle_id[:8]).strip("_") or "s3"
            nonce = f"{safe_cycle}_{gidx:03d}_{uuid.uuid4().hex[:6]}"
            sc_params = {
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities", [])),
                "target_direction": item.get("target_direction", "reader"),
                "reliability": item.get("reliability", "reliable"),
                "history": item.get("history", "keep_last"),
                "depth_qos": item.get("depth_qos", 16),
                "seed_count": item.get("seed_count", 2),
                "seed_payload_bytes": item.get("seed_payload_bytes", 0),
                "nonce": nonce,
                "topic": f"/r2f_s3_{nonce}",
            }
            if "mutation_spec" in item:
                sc_params["mutation_spec"] = dict(item["mutation_spec"])

            scenario = compile_scenario(
                target, rmw=item["rmw"], arm="mutated", repeat=0, seed=seed, parameters=sc_params
            )
            if not services.carrier.accepts(scenario):
                raise RuntimeError(f"S3 carrier rejected scenario {target_id}")

            safe_op = str(item.get("operator_chain", item["operator_id"])).replace(".", "_")[:48]
            case_dir = out / "cases" / f"case-{gidx:04d}-{safe_op}-{item['rmw']}"
            case_dir.mkdir(parents=True, exist_ok=True)
            case_domain = allocate_domain_in_bucket(domain_id, gidx, pool_size=domain_pool_size)

            prepared = services.mutation_provider.prepare(scenario)
            exec_ctx: dict[str, Any] = {
                "output_dir": str(case_dir),
                "rmw": item["rmw"],
                "domain_id": case_domain,
                "ros_setup": ros_setup,
                "sub_duration_sec": sub_duration,
            }
            if malloc_perturb is not None:
                exec_ctx["malloc_perturb"] = malloc_perturb

            case_started = time.monotonic()
            raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
            facts = services.fact_producer.produce(raw_bundle)
            verdict = services.oracle.evaluate(scenario, facts)

            # Built-in auto-control de-noising: if a hang/health_drop happened on wire injection,
            # verify with a large non-overlapping seq_offset=80 so RELIABLE SN collision is never counted as a formal bug.
            isolation_control = None
            cand_status = "unverified"
            if (
                auto_control_check
                and verdict.get("rule_id") == RULE_ENDPOINT_HANG
                and item.get("target_direction") != "qos_temporal"
                and not (facts.get("sub_timed_out") or facts.get("pub_timed_out"))
            ):
                ctrl_dir = case_dir / "control_check"
                ctrl_prepared = {
                    **prepared,
                    "nonce": f"ctrl_{nonce}",
                    "topic": f"/r2f_s3_ctrl_{nonce}",
                    "mutation_spec": {**prepared["mutation_spec"], "seq_offset": 80},
                }
                ctrl_raw = services.carrier.apply(
                    scenario,
                    ctrl_prepared,
                    execution={
                        **exec_ctx,
                        "output_dir": str(ctrl_dir),
                        "domain_id": allocate_domain_in_bucket(domain_id, gidx + 7, pool_size=domain_pool_size),
                    },
                )
                ctrl_facts = services.fact_producer.produce(ctrl_raw)
                ctrl_verdict = services.oracle.evaluate(scenario, ctrl_facts)
                if ctrl_verdict.get("verdict") == "pass":
                    isolation_control = {
                        "classification": "reliable_seq_collision_only",
                        "control_verdict": ctrl_verdict["verdict"],
                        "control_health": ctrl_facts.get("health_received_count"),
                    }
                    cand_status = "provisional"
                else:
                    isolation_control = {
                        "classification": "confirmed_sut_bug",
                        "control_verdict": ctrl_verdict["verdict"],
                        "control_rule_id": ctrl_verdict.get("rule_id"),
                    }
            elif verdict.get("candidate_eligible"):
                isolation_control = {"classification": "confirmed_sut_bug"}

            is_anomaly = verdict.get("verdict") == "anomaly"
            raw_path = Path(raw_bundle["raw_path"])
            raw_sha256 = raw_bundle["raw_sha256"]
            if artifact_diet_enabled and (not is_anomaly) and raw_path.exists() and isinstance(raw_bundle.get("raw"), Mapping):
                raw_sha256 = _apply_diet(raw_path, raw_bundle["raw"], keep_full=False)
                facts["raw_sha256"] = raw_sha256

            case_elapsed = round(time.monotonic() - case_started, 4)
            campaign_elapsed = round(time.monotonic() - started, 4)
            item_depth = int(item.get("depth", 1))
            if facts.get("preconditions_passed"):
                executed_caps.update(item.get("capabilities") or [])
                if item.get("_bfs_ops"):
                    bfs.register_observation(
                        depth=item_depth,
                        ops=list(item["_bfs_ops"]),
                        is_anomaly=is_anomaly,
                        side_channel_novel=bool(facts.get("sub_dds_error_detected")),
                    )

            if item_depth == 1:
                d1_done += 1
            elif item_depth == 2:
                d2_done += 1
            else:
                d3_done += 1

            capsule_path = case_dir / "capsule.json"
            capsule = {
                "schema": S3_CAPSULE_SCHEMA,
                "module_id": "s3",
                "run_id": run_id,
                "cycle_id": cycle_id,
                "case_index": gidx,
                "depth": item.get("depth", 1),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities", [])),
                "target_direction": item.get("target_direction", "reader"),
                "rmw": item["rmw"],
                "seed": seed,
                "original_domain_id": case_domain,
                "sub_duration_sec": sub_duration,
                "ros_setup": ros_setup,
                "malloc_perturb": malloc_perturb,
                "prepared": prepared,
                "isolation_control": isolation_control,
                "original_verdict": verdict,
                "original_facts": facts,
                "raw_path": str(raw_path),
                "raw_sha256": raw_sha256,
                "source_manifest": dict(source_manifest or {}),
            }
            _atomic_json(capsule_path, capsule)

            entry = {
                "case_index": gidx,
                "depth": item.get("depth", 1),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "target_direction": item.get("target_direction", "reader"),
                "rmw": item["rmw"],
                "domain_id": case_domain,
                "case_elapsed_sec": case_elapsed,
                "campaign_elapsed_sec": campaign_elapsed,
                "capsule_path": str(capsule_path),
                "raw_path": str(raw_path),
                "raw_sha256": raw_sha256,
                "isolation_control": isolation_control,
                "facts": facts,
                "verdict": verdict,
            }
            executed_results.append(entry)

            if verdict.get("candidate_eligible"):
                ckey = derive_s3_candidate_key(facts, verdict)
                known_coarse_keys.add(ckey.coarse_key)
                cand = {
                    "candidate_id": f"s3-{gidx:04d}-{item['operator_id']}-{item['rmw']}",
                    "module_id": "s3",
                    "target_id": target_id,
                    "operator_id": item["operator_id"],
                    "operator_chain": item.get("operator_chain", item["operator_id"]),
                    "family": item["family"],
                    "target_direction": item.get("target_direction", "reader"),
                    "rmw": item["rmw"],
                    "rule_id": verdict["rule_id"],
                    "severity": verdict.get("severity", "medium"),
                    "candidate_eligible": True,
                    "isolation_control": isolation_control,
                    "reason": verdict["reason"],
                    "capsule_path": str(capsule_path),
                    "raw_path": str(raw_path),
                    "raw_sha256": raw_sha256,
                }
                ledger.record(cand, ckey, status=cand_status, is_differential=False)
                if (stop_on_candidate and cand_status != "provisional") or stop_on_anomaly:
                    stop_reason = "candidate_found" if stop_on_candidate else "anomaly_found"
                    _save_ckpt("stopped_on_finding")
                    break

            gidx += 1
            if gidx % checkpoint_every == 0:
                _save_ckpt("running")
                _atomic_json(out / "candidate_ledger.json", ledger.to_dict())

        diffs = evaluate_s3_cross_rmw_differential(executed_results)
        for d in diffs:
            dkey = make_candidate_key(
                module_id="s3",
                rmw="+".join(d["rmws"]),
                rule_id=RULE_CROSS_RMW_DIFF,
                failure_bucket=f"diff:{d['family']}:{d['operator_id']}",
                operator_chain=str(d["operator_id"]),
                msg_type="String",
                delivery_signature="cross_rmw_diff",
            )
            ledger.record(
                {
                    "candidate_id": f"s3-diff-{d['operator_id']}",
                    "module_id": "s3",
                    "target_id": d["target_id"],
                    "operator_id": d["operator_id"],
                    "family": d["family"],
                    "rmw": "+".join(d["rmws"]),
                    "rule_id": d["rule_id"],
                    "severity": "medium",
                    "candidate_eligible": True,
                    "reason": d["reason"],
                    "per_rmw": d["per_rmw"],
                },
                dkey,
                status="unverified",
                is_differential=True,
            )
        _save_ckpt("completed")
    else:
        diffs = []

    cov_caps = executed_caps if execute else {c for it in depth1_plan for c in it.get("capabilities", [])}
    taxonomy_cov = compute_taxonomy_coverage("s3", cov_caps, scope="executed" if execute else "planned")
    _atomic_json(out / "taxonomy_coverage.json", taxonomy_cov)

    ledger_dict = ledger.to_dict()
    _atomic_json(out / "candidate_ledger.json", ledger_dict)

    report = {
        "schema": "r2f.s3-cycle-report/v1",
        "module_id": "s3",
        "run_id": run_id,
        "cycle_id": cycle_id,
        "profile_id": profile.get("profile_id"),
        "execute": bool(execute),
        "continuous_evolution": continuous_evolution,
        "stop_reason": stop_reason,
        "elapsed_sec": round(time.monotonic() - started, 4),
        "budget": {
            "planned": len(depth1_plan),
            "selected": len(executed_results) if execute else len(depth1_plan),
            "actual": len(executed_results),
            "executed": sum(1 for r in executed_results if r["facts"].get("preconditions_passed")),
            "depth1_executed": d1_done,
            "depth2_executed": d2_done,
            "depth3_executed": d3_done,
        },
        "formal_root_cause_count": ledger.formal_root_cause_count,
        "provisional_count": ledger.provisional_count,
        "differential_count": len(diffs),
        "candidate_count": ledger_dict["candidate_count"],
        "candidate_ledger_path": str(out / "candidate_ledger.json"),
        "taxonomy_coverage_path": str(out / "taxonomy_coverage.json"),
        "taxonomy_coverage": {
            "capability_coverage_pct": taxonomy_cov["capability_coverage_pct"],
            "weighted_coverage_pct": taxonomy_cov["weighted_coverage_pct"],
            "meets_80_pct_goal": taxonomy_cov["meets_80_pct_goal"],
            "meets_85_pct_goal": taxonomy_cov["meets_85_pct_goal"],
        },
        "checkpoint_path": str(out / "checkpoint.json") if execute else None,
        "results": executed_results,
        "differentials": diffs,
        "abort": None,
    }
    _atomic_json(out / "report.json", report)
    return report


def replay_s3_capsule(
    capsule_path: Path,
    *,
    output_dir: Path,
    domain_id: int,
    carrier=None,
) -> dict[str, Any]:
    """Replay a persisted S3 delivery capsule on a fresh ROS domain and compare verdicts."""
    cap_path = Path(capsule_path).resolve()
    capsule = json.loads(cap_path.read_text(encoding="utf-8"))
    if capsule.get("schema") != S3_CAPSULE_SCHEMA:
        raise ValueError(f"unsupported S3 capsule schema: {capsule.get('schema')}")

    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s3(registry, carrier=carrier)
    target_id = capsule["target_id"]
    target = registry.get_target(target_id)
    services = registry.get_services(target_id)

    saved = dict(capsule.get("prepared") or {})
    nonce = f"replay_{uuid.uuid4().hex[:8]}"
    params = {
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "capabilities": list(capsule.get("capabilities") or []),
        "target_direction": saved.get("target_direction", capsule.get("target_direction", "reader")),
        "reliability": saved.get("reliability", "reliable"),
        "history": saved.get("history", "keep_last"),
        "depth_qos": saved.get("depth", 16),
        "seed_count": saved.get("seed_count", 2),
        "seed_payload_bytes": saved.get("seed_payload_bytes", 0),
        "nonce": nonce,
        "topic": f"/r2f_s3_{nonce}",
    }
    if "mutation_spec" in saved:
        params["mutation_spec"] = dict(saved["mutation_spec"])

    scenario = compile_scenario(
        target, rmw=capsule["rmw"], arm="mutated", repeat=0, seed=int(capsule.get("seed", 0)), parameters=params
    )
    prepared = services.mutation_provider.prepare(scenario)
    exec_ctx: dict[str, Any] = {
        "output_dir": str(out),
        "rmw": capsule["rmw"],
        "domain_id": int(domain_id),
        "ros_setup": capsule.get("ros_setup", "/opt/ros/jazzy/setup.bash"),
        "sub_duration_sec": float(capsule.get("sub_duration_sec", 3.6)),
    }
    if capsule.get("malloc_perturb") is not None:
        exec_ctx["malloc_perturb"] = capsule["malloc_perturb"]

    raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
    facts = services.fact_producer.produce(raw_bundle)
    verdict = services.oracle.evaluate(scenario, facts)

    orig_v = capsule["original_verdict"]
    matches = verdict.get("verdict") == orig_v.get("verdict") and verdict.get("rule_id") == orig_v.get("rule_id")
    real_exec = bool(facts.get("preconditions_passed"))
    status = "pass" if (real_exec and matches) else "fail_divergence"

    report_path = out / "replay-report.json"
    report = {
        "schema": S3_REPLAY_SCHEMA,
        "status": status,
        "capsule_path": str(cap_path),
        "capsule_sha256": _sha256_file(cap_path),
        "target_id": target_id,
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "rmw": capsule["rmw"],
        "original_domain_id": capsule.get("original_domain_id"),
        "replay_domain_id": int(domain_id),
        "fresh_domain": int(domain_id) != capsule.get("original_domain_id"),
        "real_ros_execution": real_exec,
        "comparison_matches_original": matches,
        "original_verdict": orig_v,
        "replay_verdict": verdict,
        "replay_facts": facts,
        "raw_path": raw_bundle["raw_path"],
        "raw_sha256": raw_bundle["raw_sha256"],
        "report_path": str(report_path),
    }
    _atomic_json(report_path, report)
    return report


def audit_s3_replay(report_path: Path) -> dict[str, Any]:
    """Read-only verification audit of a persisted S3 replay-report.json."""
    rp = Path(report_path).resolve()
    data = json.loads(rp.read_text(encoding="utf-8"))
    errors: list[str] = []
    if data.get("schema") != S3_REPLAY_SCHEMA:
        errors.append("unexpected schema")
    if data.get("status") != "pass":
        errors.append(f"replay status is {data.get('status')}")
    if not data.get("real_ros_execution"):
        errors.append("real_ros_execution is false")
    if not data.get("comparison_matches_original"):
        errors.append("comparison_matches_original is false")
    raw_path = Path(data.get("raw_path", ""))
    if not raw_path.exists():
        errors.append("raw_path missing")
    elif _sha256_file(raw_path) != data.get("raw_sha256"):
        errors.append("raw_sha256 mismatch")
    cap_path = Path(data.get("capsule_path", ""))
    if not cap_path.exists():
        errors.append("capsule_path missing")
    elif _sha256_file(cap_path) != data.get("capsule_sha256"):
        errors.append("capsule_sha256 mismatch")
    return {
        "schema": "r2f.s3-delivery-replay-audit/v1",
        "report_path": str(rp),
        "valid": len(errors) == 0,
        "errors": errors,
        "operator_id": data.get("operator_id"),
        "operator_chain": data.get("operator_chain"),
        "rmw": data.get("rmw"),
        "rule_id": (data.get("replay_verdict") or {}).get("rule_id"),
        "coarse_key": ((data.get("replay_verdict") or {}).get("candidate_key") or {}).get("coarse_key"),
        "replay_domain_id": data.get("replay_domain_id"),
        "fresh_domain": data.get("fresh_domain"),
    }
