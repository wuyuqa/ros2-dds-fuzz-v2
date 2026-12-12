"""Unified S2_QOS_POLICY_HISTORY_RESOURCE continuous runner (Depth-1 BFS -> Depth-2/3 evolution),
checkpoint/resume, ArtifactDiet, Taxonomy coverage, and fresh-domain capsule replay.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import time
from typing import Any, Mapping
import uuid

from r2f.core.bfs_frontier import FrontierBFSScheduler, allocate_domain_in_bucket
from r2f.core.pipeline import (
    ArtifactDiet,
    UnifiedCandidateLedger,
    make_candidate_key,
)
from r2f.core.registry import Registry
from r2f.core.scenario import compile_scenario
from r2f.core.taxonomy import compute_taxonomy_coverage

from .module import register as register_s2
from .mutators import S2_OPERATORS, generate_s2_evolved_case, get_s2_operator
from .oracles import (
    RULE_QOS_CROSS_RMW_DIFF,
    derive_s2_candidate_key,
    evaluate_s2_cross_rmw_differential,
)

S2_PROFILE_SCHEMA = "r2f.s2-fuzz-profile/v1"
S2_CAPSULE_SCHEMA = "r2f.s2-qos-capsule/v1"
S2_REPLAY_SCHEMA = "r2f.s2-qos-replay/v1"
S2_CHECKPOINT_SCHEMA = "r2f.s2-checkpoint/v1"


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_s2_profile(profile: Mapping[str, Any]) -> bool:
    return profile.get("schema_version") == S2_PROFILE_SCHEMA


def is_s2_capsule(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S2_CAPSULE_SCHEMA


def is_s2_replay_report(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S2_REPLAY_SCHEMA


def build_s2_plan(profile: Mapping[str, Any], *, seed: int = 0) -> list[dict[str, Any]]:
    """Expand an S2 profile into an ordered Depth-1 BFS plan across RMWs."""
    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    operators = list(profile.get("operators") or sorted(S2_OPERATORS.keys()))
    max_inputs = profile.get("budget", {}).get("max_inputs")

    cases: list[dict[str, Any]] = []
    idx = 0
    for op_id in operators:
        op = get_s2_operator(op_id)
        for rmw in rmws:
            peer_rmw = rmw
            if op.cross_rmw_peer and len(rmws) >= 2:
                others = [r for r in rmws if r != rmw]
                if others:
                    peer_rmw = others[0]
            cases.append({
                "case_index": idx,
                "depth": 1,
                "operator_id": op.operator_id,
                "operator_chain": op.operator_id,
                "family": op.family,
                "capabilities": list(op.capabilities),
                "target_id": op.target_id,
                "rmw": rmw,
                "peer_rmw": peer_rmw,
                "qos_mode": op.qos_mode,
                "wire_steps": [dict(s) for s in op.wire_steps],
                "peer_config": dict(op.peer_config),
                "target_overrides": dict(op.target_overrides),
                "oracle_expectations": dict(op.oracle_expectations),
                "seed": seed,
            })
            idx += 1
            if max_inputs is not None and (not bool(profile.get("continuous_evolution", False))) and len(cases) >= int(max_inputs):
                return cases
    return cases


def _apply_diet(raw_path: Path, raw_data: Mapping[str, Any], *, keep_full: bool) -> str:
    slim = ArtifactDiet.apply(raw_data, keep_full=keep_full)
    raw_bytes = (json.dumps(slim, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    raw_path.write_bytes(raw_bytes)
    return hashlib.sha256(raw_bytes).hexdigest()


def run_s2_cycle(
    output_dir: Path,
    *,
    profile: Mapping[str, Any],
    cycle_id: str,
    run_id: str,
    execute: bool = False,
    domain_id: int = 125,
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
    """Execute or plan an S2 external/public blackbox QoS/ResourceLimits/Keyed-Instance fuzzing cycle."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s2(registry, carrier=carrier)

    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    depth1_plan = build_s2_plan(profile, seed=seed)
    continuous_evolution = bool(profile.get("continuous_evolution", False))
    artifact_diet_enabled = bool(profile.get("artifact_diet", True))
    checkpoint_every = max(1, int(profile.get("checkpoint_every", 5)))
    malloc_perturb = profile.get("runtime", {}).get("malloc_perturb", 42)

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

    target_dur = float(profile.get("runtime", {}).get("target_duration_sec", 2.45))
    ros_setup = str(profile.get("runtime", {}).get("ros_setup", "/opt/ros/jazzy/setup.bash"))

    completed_d1: set[int] = set()
    evo_idx = 0
    executed_caps: set[str] = set()
    known_coarse_keys: set[str] = set()
    bfs = FrontierBFSScheduler(
        [(op.operator_id, op.family) for op in S2_OPERATORS.values()],
        rmws,
        max_depth=3,
    )
    if resume_from is not None and Path(resume_from).is_file():
        ckpt = json.loads(Path(resume_from).read_text(encoding="utf-8"))
        if ckpt.get("schema") == S2_CHECKPOINT_SCHEMA:
            completed_d1 = {int(i) for i in ckpt.get("completed_depth1_indices", [])}
            evo_idx = int(ckpt.get("next_evolution_index", 0))
            executed_caps.update(ckpt.get("covered_capabilities", []))
            known_coarse_keys.update(str(k) for k in (ckpt.get("known_coarse_keys") or []))
            bfs.load_checkpoint(ckpt.get("bfs_state"))

    rng = random.Random(int(seed) + 2209)
    seed_pool: list[dict[str, Any]] = []
    if bfs.seen_count == 0:
        for _ in range(evo_idx):
            generate_s2_evolved_case(rng, case_index=0, rmws=rmws, seed_pool=seed_pool)

    ledger = UnifiedCandidateLedger(
        module_id="s2",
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
            "schema": S2_CHECKPOINT_SCHEMA,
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
            evo = generate_s2_evolved_case(
                rng,
                case_index=gidx,
                rmws=rmws,
                seed_pool=seed_pool,
                chosen_op_ids=fc.ops if fc is not None else None,
                rmw_override=fc.rmw if fc is not None else None,
            )
            if fc is not None:
                evo["depth"] = fc.depth
                evo["_bfs_ops"] = list(fc.ops)
            evo_idx += 1
            return evo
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

            safe_cycle = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in cycle_id[:8]).strip("_") or "s2"
            nonce = f"{safe_cycle}_{gidx:03d}_{uuid.uuid4().hex[:6]}"
            case_dur = float((item.get("target_overrides") or {}).get("duration_sec", target_dur))
            sc_params = {
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities") or []),
                "peer_rmw": item.get("peer_rmw") or item["rmw"],
                "qos_mode": item.get("qos_mode") or "standard_sedp_rxo_and_key_flood",
                "wire_steps": [dict(s) for s in (item.get("wire_steps") or [])],
                "peer_config": dict(item.get("peer_config") or {}),
                "target_overrides": dict(item.get("target_overrides") or {}),
                "oracle_expectations": dict(item.get("oracle_expectations") or {}),
                "target_duration_sec": case_dur,
                "nonce": nonce,
                "prefix": f"/r2f_s2_{nonce[:10]}",
            }

            scenario = compile_scenario(
                target, rmw=item["rmw"], arm="mutated", repeat=0, seed=seed, parameters=sc_params
            )
            if not services.carrier.accepts(scenario):
                raise RuntimeError(f"S2 carrier rejected scenario {target_id}")

            safe_op = str(item.get("operator_chain", item["operator_id"])).replace(".", "_").replace("+", "__")[:52]
            case_dir = out / "cases" / f"case-{gidx:04d}-{safe_op}-{item['rmw']}"
            case_dir.mkdir(parents=True, exist_ok=True)
            case_domain = allocate_domain_in_bucket(domain_id, gidx, pool_size=domain_pool_size)

            prepared = services.mutation_provider.prepare(scenario)
            exec_ctx: dict[str, Any] = {
                "output_dir": str(case_dir),
                "rmw": item["rmw"],
                "peer_rmw": sc_params["peer_rmw"],
                "domain_id": case_domain,
                "ros_setup": ros_setup,
                "target_duration_sec": case_dur,
                "malloc_perturb": malloc_perturb,
            }

            case_started = time.monotonic()
            raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
            if isinstance(raw_bundle.get("raw"), dict):
                raw_bundle["raw"].setdefault("operator_id", item["operator_id"])
                raw_bundle["raw"].setdefault("operator_chain", item.get("operator_chain", item["operator_id"]))
                raw_bundle["raw"].setdefault("family", item["family"])
                raw_bundle["raw"].setdefault("peer_rmw", sc_params["peer_rmw"])
                raw_bundle["raw"].setdefault("qos_mode", sc_params["qos_mode"])
                raw_bundle["raw"].setdefault("oracle_expectations", prepared.get("oracle_expectations") or {})
                raw_bundle["raw"].setdefault("mutation_spec", prepared.get("mutation_spec") or {})
                raw_path_init = Path(raw_bundle["raw_path"])
                if raw_path_init.exists():
                    rb = (json.dumps(raw_bundle["raw"], sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
                    raw_path_init.write_bytes(rb)
                    raw_bundle["raw_sha256"] = hashlib.sha256(rb).hexdigest()

            facts = services.fact_producer.produce(raw_bundle)
            verdict = services.oracle.evaluate(scenario, facts)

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
                if is_anomaly or int(facts.get("wire_packet_count", 0)) > 0:
                    seed_pool.append({"operator_id": item["operator_id"], "rmw": item["rmw"]})
                obs_ops = list(item.get("_bfs_ops") or [item["operator_id"]])
                bfs.register_observation(
                    depth=item_depth,
                    ops=obs_ops,
                    is_anomaly=is_anomaly,
                    side_channel_novel=bool(
                        int(facts.get("sub_incompat_qos_count", 0)) > 0
                        or int(facts.get("pub_incompat_qos_count", 0)) > 0
                    ),
                )

            if item_depth == 1:
                d1_done += 1
            elif item_depth == 2:
                d2_done += 1
            else:
                d3_done += 1

            capsule_path = case_dir / "capsule.json"
            capsule = {
                "schema": S2_CAPSULE_SCHEMA,
                "module_id": "s2",
                "run_id": run_id,
                "cycle_id": cycle_id,
                "case_index": gidx,
                "depth": int(item.get("depth", 1)),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities") or []),
                "rmw": item["rmw"],
                "peer_rmw": sc_params["peer_rmw"],
                "qos_mode": sc_params["qos_mode"],
                "seed": seed,
                "original_domain_id": case_domain,
                "target_duration_sec": case_dur,
                "ros_setup": ros_setup,
                "malloc_perturb": malloc_perturb,
                "prepared": prepared,
                "original_verdict": verdict,
                "original_facts": facts,
                "raw_path": str(raw_path),
                "raw_sha256": raw_sha256,
                "source_manifest": dict(source_manifest or {}),
            }
            _atomic_json(capsule_path, capsule)

            entry = {
                "case_index": gidx,
                "depth": int(item.get("depth", 1)),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "rmw": item["rmw"],
                "peer_rmw": sc_params["peer_rmw"],
                "qos_mode": sc_params["qos_mode"],
                "domain_id": case_domain,
                "case_elapsed_sec": case_elapsed,
                "campaign_elapsed_sec": campaign_elapsed,
                "capsule_path": str(capsule_path),
                "raw_path": str(raw_path),
                "raw_sha256": raw_sha256,
                "facts": facts,
                "verdict": verdict,
            }
            executed_results.append(entry)

            if verdict.get("candidate_eligible"):
                ckey = derive_s2_candidate_key(facts, verdict)
                known_coarse_keys.add(ckey.coarse_key)
                cand = {
                    "candidate_id": f"s2-{gidx:04d}-{item['operator_id']}-{item['rmw']}",
                    "module_id": "s2",
                    "target_id": target_id,
                    "operator_id": item["operator_id"],
                    "operator_chain": item.get("operator_chain", item["operator_id"]),
                    "family": item["family"],
                    "rmw": item["rmw"],
                    "peer_rmw": sc_params["peer_rmw"],
                    "qos_mode": sc_params["qos_mode"],
                    "rule_id": verdict["rule_id"],
                    "severity": verdict.get("severity", "medium"),
                    "candidate_eligible": True,
                    "reason": verdict["reason"],
                    "capsule_path": str(capsule_path),
                    "raw_path": str(raw_path),
                    "raw_sha256": raw_sha256,
                }
                ledger.record(cand, ckey, status="unverified", is_differential=False)
                if stop_on_candidate or stop_on_anomaly:
                    stop_reason = "candidate_found" if stop_on_candidate else "anomaly_found"
                    _save_ckpt("stopped_on_finding")
                    break

            gidx += 1
            if gidx % checkpoint_every == 0:
                _save_ckpt("running")
                _atomic_json(out / "candidate_ledger.json", ledger.to_dict())

        diffs = evaluate_s2_cross_rmw_differential(executed_results)
        for d in diffs:
            dkey = make_candidate_key(
                module_id="s2",
                rmw="+".join(d["rmws"]),
                rule_id=RULE_QOS_CROSS_RMW_DIFF,
                failure_bucket=f"diff:{d['family']}:{d['operator_id']}",
                operator_chain=str(d["operator_id"]),
                msg_type="cross_rmw",
                delivery_signature="cross_rmw_diff",
            )
            ledger.record(
                {
                    "candidate_id": f"s2-diff-{d['operator_id']}",
                    "module_id": "s2",
                    "target_id": d["target_id"],
                    "operator_id": d["operator_id"],
                    "family": d["family"],
                    "rmw": "+".join(d["rmws"]),
                    "rule_id": RULE_QOS_CROSS_RMW_DIFF,
                    "severity": "medium",
                    "candidate_eligible": True,
                    "reason": d["reason"],
                    "per_rmw": d["outcomes"],
                },
                dkey,
                status="unverified",
                is_differential=True,
            )
        _save_ckpt("completed")
    else:
        diffs = []

    cov_caps = executed_caps if execute else {c for it in depth1_plan for c in it.get("capabilities", [])}
    taxonomy_cov = compute_taxonomy_coverage("s2", cov_caps, scope="executed" if execute else "planned")
    _atomic_json(out / "taxonomy_coverage.json", taxonomy_cov)

    ledger_dict = ledger.to_dict()
    _atomic_json(out / "candidate_ledger.json", ledger_dict)

    report = {
        "schema": "r2f.s2-cycle-report/v1",
        "module_id": "s2",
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


def replay_s2_capsule(
    capsule_path: Path,
    *,
    output_dir: Path,
    domain_id: int,
    carrier=None,
) -> dict[str, Any]:
    """Replay a persisted S2 capsule on a fresh ROS domain and compare verdicts."""
    cap_path = Path(capsule_path).resolve()
    capsule = json.loads(cap_path.read_text(encoding="utf-8"))
    if capsule.get("schema") != S2_CAPSULE_SCHEMA:
        raise ValueError(f"unsupported S2 capsule schema: {capsule.get('schema')}")

    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s2(registry, carrier=carrier)
    target_id = capsule["target_id"]
    target = registry.get_target(target_id)
    services = registry.get_services(target_id)

    saved = dict(capsule.get("prepared") or {})
    saved_mut = dict(saved.get("mutation_spec") or {})
    nonce = f"replay_{uuid.uuid4().hex[:8]}"
    case_dur = float(capsule.get("target_duration_sec", 2.45))
    params = {
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "capabilities": list(capsule.get("capabilities") or []),
        "peer_rmw": saved.get("peer_rmw") or capsule.get("peer_rmw") or capsule["rmw"],
        "qos_mode": saved_mut.get("qos_mode") or capsule.get("qos_mode") or "standard_sedp_rxo_and_key_flood",
        "wire_steps": [dict(s) for s in (saved_mut.get("wire_steps") or [])],
        "peer_config": dict(saved_mut.get("peer_config") or {}),
        "target_overrides": dict(saved_mut.get("target_overrides") or {}),
        "oracle_expectations": dict(saved.get("oracle_expectations") or {}),
        "target_duration_sec": case_dur,
        "nonce": nonce,
        "prefix": f"/r2f_s2_{nonce[:10]}",
    }

    scenario = compile_scenario(
        target, rmw=capsule["rmw"], arm="mutated", repeat=0, seed=int(capsule.get("seed", 0)), parameters=params
    )
    prepared = services.mutation_provider.prepare(scenario)
    exec_ctx: dict[str, Any] = {
        "output_dir": str(out),
        "rmw": capsule["rmw"],
        "peer_rmw": params["peer_rmw"],
        "domain_id": int(domain_id),
        "ros_setup": capsule.get("ros_setup", "/opt/ros/jazzy/setup.bash"),
        "target_duration_sec": case_dur,
        "malloc_perturb": capsule.get("malloc_perturb", 42),
    }

    raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
    if isinstance(raw_bundle.get("raw"), dict):
        raw_bundle["raw"].setdefault("operator_id", capsule["operator_id"])
        raw_bundle["raw"].setdefault("operator_chain", capsule.get("operator_chain", capsule["operator_id"]))
        raw_bundle["raw"].setdefault("family", capsule["family"])
        raw_bundle["raw"].setdefault("peer_rmw", params["peer_rmw"])
        raw_bundle["raw"].setdefault("qos_mode", params["qos_mode"])
        raw_bundle["raw"].setdefault("oracle_expectations", prepared.get("oracle_expectations") or {})
        raw_bundle["raw"].setdefault("mutation_spec", prepared.get("mutation_spec") or {})
        raw_p = Path(raw_bundle["raw_path"])
        if raw_p.exists():
            rb = (json.dumps(raw_bundle["raw"], sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
            raw_p.write_bytes(rb)
            raw_bundle["raw_sha256"] = hashlib.sha256(rb).hexdigest()

    facts = services.fact_producer.produce(raw_bundle)
    verdict = services.oracle.evaluate(scenario, facts)

    orig_v = capsule["original_verdict"]
    matches = (
        verdict.get("verdict") == orig_v.get("verdict")
        and verdict.get("rule_id") == orig_v.get("rule_id")
        and verdict.get("failure_bucket") == orig_v.get("failure_bucket")
    )
    real_exec = bool(facts.get("preconditions_passed"))
    status = "pass" if (real_exec and matches) else "fail_divergence"

    report_path = out / "replay-report.json"
    report = {
        "schema": S2_REPLAY_SCHEMA,
        "status": status,
        "capsule_path": str(cap_path),
        "capsule_sha256": _sha256_file(cap_path),
        "target_id": target_id,
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "rmw": capsule["rmw"],
        "peer_rmw": params["peer_rmw"],
        "qos_mode": params["qos_mode"],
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


def audit_s2_replay(report_path: Path) -> dict[str, Any]:
    """Read-only verification audit of a persisted S2 replay-report.json."""
    rp = Path(report_path).resolve()
    data = json.loads(rp.read_text(encoding="utf-8"))
    errors: list[str] = []
    if data.get("schema") != S2_REPLAY_SCHEMA:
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
        "schema": "r2f.s2-qos-replay-audit/v1",
        "report_path": str(rp),
        "valid": len(errors) == 0,
        "errors": errors,
        "operator_id": data.get("operator_id"),
        "operator_chain": data.get("operator_chain"),
        "rmw": data.get("rmw"),
        "peer_rmw": data.get("peer_rmw"),
        "qos_mode": data.get("qos_mode"),
        "rule_id": (data.get("replay_verdict") or {}).get("rule_id"),
        "failure_bucket": (data.get("replay_verdict") or {}).get("failure_bucket"),
        "replay_domain_id": data.get("replay_domain_id"),
        "fresh_domain": data.get("fresh_domain"),
    }
