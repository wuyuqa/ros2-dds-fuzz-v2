"""Unified S5_WIRE_CDR_PAYLOAD continuous runner (Depth-1 BFS -> Depth-2+ evolution),
checkpoint/resume, ArtifactDiet, Taxonomy coverage ledger, and fresh-domain replay.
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

from .module import register as register_s5
from .mutators import (
    S5_BFS_PRIMITIVES,
    available_s5_operators,
    generate_evolved_case,
    get_s5_operator,
)
from .oracles import (
    RULE_CROSS_RMW_DIFF,
    derive_s5_candidate_key,
    evaluate_cross_rmw_differential,
)

S5_PROFILE_SCHEMA = "r2f.s5-fuzz-profile/v1"
S5_CAPSULE_SCHEMA = "r2f.s5-wire-capsule/v1"
S5_REPLAY_SCHEMA = "r2f.s5-wire-replay/v1"
S5_CHECKPOINT_SCHEMA = "r2f.s5-checkpoint/v1"


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_s5_profile(profile: Mapping[str, Any]) -> bool:
    return profile.get("schema_version") == S5_PROFILE_SCHEMA


def is_s5_capsule(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S5_CAPSULE_SCHEMA


def is_s5_replay_report(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S5_REPLAY_SCHEMA


def build_s5_plan(profile: Mapping[str, Any], *, seed: int = 0) -> list[dict[str, Any]]:
    """Expand an S5 profile into an ordered Depth-1 BFS plan (including cross-RMW pairs)."""
    if profile.get("skip_depth1"):
        return []
    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    operators = list(profile.get("operators") or available_s5_operators())
    reliabilities = list(profile.get("reliabilities") or ["reliable"])
    max_inputs = profile.get("budget", {}).get("max_inputs")

    cases: list[dict[str, Any]] = []
    idx = 0
    for reliability in reliabilities:
        for operator_id in operators:
            op = get_s5_operator(operator_id)
            if op.mode == "cross_rmw_roundtrip":
                # Emit both directions across the first two RMWs if available.
                pairs = (
                    [(rmws[0], rmws[1]), (rmws[1], rmws[0])]
                    if len(rmws) >= 2
                    else [(rmws[0], rmws[0])]
                )
                for pub_rmw, sub_rmw in pairs:
                    cases.append({
                        "case_index": idx,
                        "depth": 1,
                        "operator_id": op.operator_id,
                        "operator_chain": f"{op.operator_id}[{pub_rmw}->{sub_rmw}]",
                        "family": op.family,
                        "capabilities": list(op.capabilities),
                        "target_id": op.target_id,
                        "msg_type": op.msg_type,
                        "expect_invalid": op.expect_invalid,
                        "rmw": sub_rmw,
                        "pub_rmw": pub_rmw,
                        "sub_rmw": sub_rmw,
                        "mode": op.mode,
                        "pub_variant": op.pub_variant,
                        "reliability": reliability,
                        "seed": seed,
                    })
                    idx += 1
                    if max_inputs is not None and len(cases) >= int(max_inputs):
                        return cases
            else:
                for rmw in rmws:
                    cases.append({
                        "case_index": idx,
                        "depth": 1,
                        "operator_id": op.operator_id,
                        "operator_chain": op.operator_id,
                        "family": op.family,
                        "capabilities": list(op.capabilities),
                        "target_id": op.target_id,
                        "msg_type": op.msg_type,
                        "expect_invalid": op.expect_invalid,
                        "rmw": rmw,
                        "pub_rmw": rmw,
                        "sub_rmw": rmw,
                        "mode": op.mode,
                        "pub_variant": op.pub_variant,
                        "reliability": reliability,
                        "seed": seed,
                    })
                    idx += 1
                    if max_inputs is not None and len(cases) >= int(max_inputs):
                        return cases
    return cases


def _apply_artifact_diet_to_raw_file(raw_path: Path, raw_data: Mapping[str, Any], *, keep_full: bool) -> str:
    """Rewrite raw.jsonl with ArtifactDiet when clean pass; return updated SHA-256."""
    slimmed = ArtifactDiet.apply(raw_data, keep_full=keep_full)
    raw_bytes = (json.dumps(slimmed, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    raw_path.write_bytes(raw_bytes)
    return hashlib.sha256(raw_bytes).hexdigest()


def run_s5_cycle(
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
    """Execute or plan an S5 wire CDR fuzzing cycle (Depth-1 BFS -> Depth-2+ evolution)."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s5(registry, carrier=carrier)

    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    depth1_plan = build_s5_plan(profile, seed=seed)
    continuous_evolution = bool(profile.get("continuous_evolution", False))
    persistent_turbo = bool(profile.get("persistent_turbo", False))
    turbo_batch_size = max(2, int(profile.get("turbo_batch_size", 15)))
    turbo_msg_types = list(
        profile.get("turbo_msg_types")
        or [
            "ParameterEvent",
            "DiagnosticArray",
            "ParameterDescriptor",
            "SolidPrimitive",
            "NodeEntitiesInfo",
            "FieldType",
            "UInt8MultiArray",
        ]
    )
    artifact_diet_enabled = bool(profile.get("artifact_diet", True))
    checkpoint_every = max(1, int(profile.get("checkpoint_every", 5)))
    malloc_perturb = profile.get("runtime", {}).get("malloc_perturb")

    # Effective caps
    profile_max_inputs = profile.get("budget", {}).get("max_inputs")
    if max_inputs is not None and int(max_inputs) <= 0 and continuous_evolution:
        effective_max_inputs: int | None = None
    else:
        effective_max_inputs = (
            int(max_inputs)
            if max_inputs is not None
            else (int(profile_max_inputs) if profile_max_inputs is not None else len(depth1_plan))
        )
    if not continuous_evolution and effective_max_inputs is not None:
        depth1_plan = depth1_plan[:effective_max_inputs]

    sub_duration = float(profile.get("runtime", {}).get("sub_duration_sec", 3.6))
    ros_setup = str(profile.get("runtime", {}).get("ros_setup", "/opt/ros/jazzy/setup.bash"))
    idl_overlay_setup = profile.get("runtime", {}).get("idl_overlay_setup")

    # Optional resume from checkpoint.json
    completed_depth1: set[int] = set()
    evolution_idx = 0
    executed_capabilities: set[str] = set()
    known_coarse_keys: set[str] = set()
    bfs = FrontierBFSScheduler(S5_BFS_PRIMITIVES, rmws, max_depth=3)
    if resume_from is not None and Path(resume_from).is_file():
        ckpt = json.loads(Path(resume_from).read_text(encoding="utf-8"))
        if ckpt.get("schema") == S5_CHECKPOINT_SCHEMA:
            completed_depth1 = set(int(i) for i in ckpt.get("completed_depth1_indices", []))
            evolution_idx = int(ckpt.get("next_evolution_index", 0))
            executed_capabilities.update(ckpt.get("covered_capabilities", []))
            known_coarse_keys.update(str(k) for k in (ckpt.get("known_coarse_keys") or []))
            bfs.load_checkpoint(ckpt.get("bfs_state"))

    rng = random.Random(int(seed) + 1337)
    if bfs.seen_count == 0:
        for _ in range(evolution_idx):
            generate_evolved_case(rng, evolution_index=0, rmws=rmws, seed=seed)

    ledger = UnifiedCandidateLedger(
        module_id="s5",
        run_id=run_id,
        cycle_id=cycle_id,
        profile_id=profile.get("profile_id"),
    )

    started = time.monotonic()
    executed_results: list[dict[str, Any]] = []
    stop_reason = "execute_false_planned_only" if not execute else "plan_exhausted"
    depth1_completed_now = 0
    depth2_executed_now = 0
    depth3_executed_now = 0
    turbo_batches_executed = 0
    turbo_steps_executed = 0
    turbo_isolated_confirmations = 0
    turbo_template_miss_count = 0

    def _save_checkpoint(status_label: str) -> None:
        ckpt_payload = {
            "schema": S5_CHECKPOINT_SCHEMA,
            "run_id": run_id,
            "cycle_id": cycle_id,
            "profile_id": profile.get("profile_id"),
            "seed": seed,
            "status": status_label,
            "completed_depth1_indices": sorted(completed_depth1),
            "next_evolution_index": evolution_idx,
            "executed_count": len(executed_results),
            "formal_root_cause_count": ledger.formal_root_cause_count,
            "covered_capabilities": sorted(executed_capabilities),
            "known_coarse_keys": sorted(known_coarse_keys),
            "bfs_state": bfs.to_checkpoint(),
            "elapsed_sec": round(time.monotonic() - started, 4),
        }
        _atomic_json(out / "checkpoint.json", ckpt_payload)

    def _next_item(global_idx: int) -> dict[str, Any] | None:
        nonlocal evolution_idx
        for d1_idx, item in enumerate(depth1_plan):
            if d1_idx not in completed_depth1:
                completed_depth1.add(d1_idx)
                return {**item, "case_index": global_idx, "_depth1_idx": d1_idx}
        if continuous_evolution:
            fc = bfs.next_candidate()
            evo = generate_evolved_case(
                rng,
                evolution_index=evolution_idx,
                rmws=rmws,
                seed=seed,
                rmw_override=fc.rmw if fc is not None else None,
                bfs_ops=fc.ops if fc is not None else None,
                depth_override=fc.depth if fc is not None else None,
            )
            if fc is not None:
                evo["_bfs_ops"] = list(fc.ops)
            evolution_idx += 1
            return {**evo, "case_index": global_idx}
        return None

    if execute:
        global_idx = 0
        turbo_pair_cursor = 0
        while True:
            if effective_max_inputs is not None and len(executed_results) >= effective_max_inputs:
                stop_reason = "max_inputs_reached" if continuous_evolution else "plan_exhausted"
                break
            if max_seconds is not None and (time.monotonic() - started) >= float(max_seconds):
                stop_reason = "wall_clock_cap_reached"
                break

            # Persistent-session turbo batch path for Depth-2+ once Depth-1 is complete
            d1_remaining = any(i not in completed_depth1 for i in range(len(depth1_plan)))
            if (
                (not d1_remaining)
                and continuous_evolution
                and persistent_turbo
                and hasattr(registry.get_services("wire.cdr_payload_bounds.fuzz_v1").carrier, "apply_batch_turbo")
            ):
                pair_idx = turbo_pair_cursor
                turbo_pair_cursor += 1
                batch_rmw = rmws[pair_idx % len(rmws)]
                batch_msg = turbo_msg_types[(pair_idx // len(rmws)) % len(turbo_msg_types)]
                turbo_rels = list(profile.get("turbo_reliabilities") or profile.get("reliabilities") or ["reliable"])
                batch_rel = str(turbo_rels[(pair_idx // max(1, len(rmws) * len(turbo_msg_types))) % len(turbo_rels)])
                remain = (effective_max_inputs - len(executed_results)) if effective_max_inputs is not None else turbo_batch_size
                bsize = min(turbo_batch_size, remain)
                batch_items: list[dict[str, Any]] = []
                for _ in range(bsize):
                    fc = bfs.next_candidate(rmw_filter=batch_rmw)
                    evo = generate_evolved_case(
                        rng,
                        evolution_index=evolution_idx,
                        rmws=rmws,
                        seed=seed,
                        msg_type_override=batch_msg,
                        rmw_override=batch_rmw,
                        bfs_ops=fc.ops if fc is not None else None,
                        depth_override=fc.depth if fc is not None else None,
                    )
                    evo["reliability"] = batch_rel
                    if fc is not None:
                        evo["_bfs_ops"] = list(fc.ops)
                    evolution_idx += 1
                    batch_items.append(evo)

                services_b = registry.get_services("wire.cdr_payload_bounds.fuzz_v1")
                batch_domain = allocate_domain_in_bucket(domain_id, global_idx, pool_size=domain_pool_size)
                batch_res = services_b.carrier.apply_batch_turbo(
                    batch_items,
                    rmw=batch_rmw,
                    msg_type=batch_msg,
                    domain_id=batch_domain,
                    reliability=batch_rel,
                    ros_setup=ros_setup,
                    idl_overlay_setup=idl_overlay_setup,
                    malloc_perturb=malloc_perturb,
                )
                turbo_batches_executed += 1
                if not batch_res.get("template_captured"):
                    turbo_template_miss_count += 1
                suspicious_item: dict[str, Any] | None = None
                for st in batch_res.get("steps") or []:
                    sidx = int(st["step_index"])
                    b_item = batch_items[sidx]
                    turbo_steps_executed += 1
                    if st.get("suspicious"):
                        suspicious_item = {
                            **b_item,
                            "reliability": batch_rel,
                            "case_index": global_idx,
                            "turbo_suspicious_reasons": list(st.get("suspicious_reasons") or []),
                        }
                        break
                    # Record lightweight turbo clean-pass entry (aligned with 7-module pipeline schema)
                    executed_capabilities.update(b_item.get("capabilities") or [])
                    b_depth = int(b_item.get("depth", 2))
                    if b_depth >= 3:
                        depth3_executed_now += 1
                    else:
                        depth2_executed_now += 1
                    tpl_ok = bool(batch_res.get("template_captured"))
                    health_ok = bool(st.get("health_ok"))
                    executed_results.append({
                        "case_index": global_idx,
                        "depth": b_depth,
                        "turbo_batched": True,
                        "case_elapsed_sec": round(float(batch_res.get("elapsed_sec", 0.0)) / max(1, len(batch_res.get("steps") or [])), 4),
                        "campaign_elapsed_sec": round(time.monotonic() - started, 4),
                        "target_id": b_item["target_id"],
                        "operator_id": b_item["operator_id"],
                        "operator_chain": b_item["operator_chain"],
                        "family": b_item["family"],
                        "rmw": batch_rmw,
                        "mode": "persistent_turbo",
                        "reliability": batch_rel,
                        "domain_id": batch_domain,
                        "facts": {
                            "preconditions_passed": tpl_ok,
                            "preconditions": {
                                "passed": tpl_ok,
                                "failure_reason": None if tpl_ok else "template_not_captured",
                                "checks": [
                                    {
                                        "name": "template_captured",
                                        "passed": tpl_ok,
                                        "detail": "" if tpl_ok else "template_not_captured",
                                    },
                                    {
                                        "name": "mutation_or_probe_dispatched",
                                        "passed": tpl_ok,
                                        "detail": "",
                                    },
                                ],
                            },
                            "injection_performed": tpl_ok,
                            "injected_packet_count": int(st.get("injected_packet_count", 1)),
                            "msg_type": batch_msg,
                            "rss_delta_kb": st.get("rss_delta_kb", 0),
                            "fd_delta": st.get("fd_delta", 0),
                            "subscriber_returncode": 0,
                            "health_probe_passed": health_ok,
                            "injected_delivery_count": int(st.get("injected_delivery_count", 0)),
                        },
                        "verdict": {
                            "verdict": "pass",
                            "candidate_eligible": False,
                            "rule_id": None,
                            "reason": "Turbo batch step cleanly rejected and health probe passed.",
                        },
                    })
                    global_idx += 1

                if suspicious_item is None:
                    _save_checkpoint("running")
                    _atomic_json(out / "candidate_ledger.json", ledger.to_dict())
                    continue
                # Isolate the exact suspicious step in single-shot mode below to emit a standalone capsule!
                turbo_isolated_confirmations += 1
                item = suspicious_item
            else:
                item = _next_item(global_idx)
                if item is None:
                    stop_reason = "plan_exhausted"
                    break

            target_id = item["target_id"]
            target = registry.get_target(target_id)
            services = registry.get_services(target_id)

            safe_cycle = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in cycle_id[:8]).strip("_") or "s5"
            nonce = f"{safe_cycle}_{global_idx:03d}_{uuid.uuid4().hex[:6]}"
            scenario_params = {
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities", [])),
                "msg_type": item["msg_type"],
                "expect_invalid": item["expect_invalid"],
                "reliability": item["reliability"],
                "mode": item.get("mode", "single_shot"),
                "pub_rmw": item.get("pub_rmw", item["rmw"]),
                "sub_rmw": item.get("sub_rmw", item["rmw"]),
                "pub_variant": item.get("pub_variant", "normal"),
                "nonce": nonce,
                "topic": f"/r2f_s5_{nonce}",
            }
            if "mutation_spec" in item:
                scenario_params["mutation_spec"] = dict(item["mutation_spec"])

            scenario = compile_scenario(
                target,
                rmw=item["rmw"],
                arm="mutated",
                repeat=0,
                seed=seed,
                parameters=scenario_params,
            )
            if not services.carrier.accepts(scenario):
                raise RuntimeError(f"S5 carrier rejected scenario {target_id}")

            safe_op = str(item.get("operator_chain", item["operator_id"])).replace(".", "_").replace("/", "_").replace("->", "_")[:48]
            case_dir = out / "cases" / f"case-{global_idx:04d}-{safe_op}-{item['rmw']}"
            case_dir.mkdir(parents=True, exist_ok=True)
            case_domain = allocate_domain_in_bucket(domain_id, global_idx, pool_size=domain_pool_size)

            prepared = services.mutation_provider.prepare(scenario)
            exec_ctx: dict[str, Any] = {
                "output_dir": str(case_dir),
                "rmw": item["rmw"],
                "pub_rmw": item.get("pub_rmw", item["rmw"]),
                "sub_rmw": item.get("sub_rmw", item["rmw"]),
                "domain_id": case_domain,
                "ros_setup": ros_setup,
                "sub_duration_sec": (
                    max(sub_duration, 4.4) if item.get("mode") == "burst_stateful" else sub_duration
                ),
            }
            if idl_overlay_setup:
                exec_ctx["idl_overlay_setup"] = idl_overlay_setup
            if malloc_perturb is not None:
                exec_ctx["malloc_perturb"] = malloc_perturb

            case_started = time.monotonic()
            raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
            facts = services.fact_producer.produce(raw_bundle)
            verdict = services.oracle.evaluate(scenario, facts)

            is_anomaly = verdict.get("verdict") == "anomaly"
            raw_path = Path(raw_bundle["raw_path"])
            raw_sha256 = raw_bundle["raw_sha256"]
            if artifact_diet_enabled and (not is_anomaly) and raw_path.exists() and isinstance(raw_bundle.get("raw"), Mapping):
                raw_sha256 = _apply_artifact_diet_to_raw_file(raw_path, raw_bundle["raw"], keep_full=False)
                facts["raw_sha256"] = raw_sha256

            case_elapsed = round(time.monotonic() - case_started, 4)
            campaign_elapsed = round(time.monotonic() - started, 4)
            item_depth = int(item.get("depth", 1))
            if facts.get("injection_performed"):
                executed_capabilities.update(item.get("capabilities") or [])
                if item.get("_bfs_ops"):
                    bfs.register_observation(
                        depth=item_depth,
                        ops=list(item["_bfs_ops"]),
                        is_anomaly=is_anomaly,
                        side_channel_novel=bool(
                            int(facts.get("rss_delta_kb") or 0) >= 8192
                            or int(facts.get("injected_delivery_count", 0)) > 0
                        ),
                    )

            if item_depth == 1:
                depth1_completed_now += 1
            elif item_depth == 2:
                depth2_executed_now += 1
            else:
                depth3_executed_now += 1

            capsule_path = case_dir / "capsule.json"
            capsule = {
                "schema": S5_CAPSULE_SCHEMA,
                "module_id": "s5",
                "run_id": run_id,
                "cycle_id": cycle_id,
                "case_index": global_idx,
                "depth": item.get("depth", 1),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities", [])),
                "rmw": item["rmw"],
                "pub_rmw": item.get("pub_rmw", item["rmw"]),
                "sub_rmw": item.get("sub_rmw", item["rmw"]),
                "mode": item.get("mode", "single_shot"),
                "pub_variant": item.get("pub_variant", "normal"),
                "msg_type": item["msg_type"],
                "reliability": item["reliability"],
                "expect_invalid": item["expect_invalid"],
                "seed": seed,
                "original_domain_id": case_domain,
                "sub_duration_sec": exec_ctx["sub_duration_sec"],
                "ros_setup": ros_setup,
                "idl_overlay_setup": idl_overlay_setup,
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
                "case_index": global_idx,
                "depth": item.get("depth", 1),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "rmw": item["rmw"],
                "mode": item.get("mode", "single_shot"),
                "reliability": item["reliability"],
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
                ckey = derive_s5_candidate_key(facts, verdict)
                known_coarse_keys.add(ckey.coarse_key)
                cand = {
                    "candidate_id": f"s5-{global_idx:04d}-{item['operator_id']}-{item['rmw']}",
                    "module_id": "s5",
                    "target_id": target_id,
                    "operator_id": item["operator_id"],
                    "operator_chain": item.get("operator_chain", item["operator_id"]),
                    "family": item["family"],
                    "msg_type": item["msg_type"],
                    "mode": item.get("mode", "single_shot"),
                    "rmw": item["rmw"],
                    "rule_id": verdict["rule_id"],
                    "severity": verdict.get("severity", "medium"),
                    "candidate_eligible": True,
                    "reason": verdict["reason"],
                    "capsule_path": str(capsule_path),
                    "raw_path": str(raw_path),
                    "raw_sha256": raw_sha256,
                    "injected_packet_hashes": facts.get("injected_packet_hashes", []),
                }
                ledger.record(cand, ckey, status="unverified", is_differential=False)
                if stop_on_candidate or stop_on_anomaly:
                    stop_reason = "candidate_found" if stop_on_candidate else "anomaly_found"
                    _save_checkpoint("stopped_on_finding")
                    break

            global_idx += 1
            if global_idx % checkpoint_every == 0:
                _save_checkpoint("running")
                _atomic_json(out / "candidate_ledger.json", ledger.to_dict())

        # Cross-RMW differential check across executed pairs (tracked separately in ledger)
        differentials = evaluate_cross_rmw_differential(executed_results)
        for diff in differentials:
            dkey = make_candidate_key(
                module_id="s5",
                rmw="+".join(diff["rmws"]),
                rule_id=RULE_CROSS_RMW_DIFF,
                failure_bucket=f"diff:{diff['family']}:{diff['operator_id']}",
                operator_chain=str(diff["operator_id"]),
                msg_type=str(diff.get("msg_type", "unknown")),
                delivery_signature="cross_rmw_diff",
            )
            ledger.record(
                {
                    "candidate_id": f"s5-diff-{diff['operator_id']}",
                    "module_id": "s5",
                    "target_id": diff["target_id"],
                    "operator_id": diff["operator_id"],
                    "family": diff["family"],
                    "rmw": "+".join(diff["rmws"]),
                    "rule_id": diff["rule_id"],
                    "severity": diff.get("severity", "medium"),
                    "candidate_eligible": True,
                    "reason": diff["reason"],
                    "per_rmw": diff["per_rmw"],
                },
                dkey,
                status="unverified",
                is_differential=True,
            )
        _save_checkpoint("completed")
    else:
        differentials = []

    # Taxonomy coverage ledger (planned when execute=False, executed when execute=True)
    if execute:
        cov_caps = executed_capabilities
        cov_scope = "executed"
    else:
        cov_caps = {cap for item in depth1_plan for cap in item.get("capabilities", [])}
        cov_scope = "planned"

    taxonomy_cov = compute_taxonomy_coverage("s5", cov_caps, scope=cov_scope)
    _atomic_json(out / "taxonomy_coverage.json", taxonomy_cov)

    elapsed = round(time.monotonic() - started, 4)
    ledger_dict = ledger.to_dict()
    _atomic_json(out / "candidate_ledger.json", ledger_dict)

    report = {
        "schema": "r2f.s5-cycle-report/v2",
        "module_id": "s5",
        "run_id": run_id,
        "cycle_id": cycle_id,
        "profile_id": profile.get("profile_id"),
        "execute": bool(execute),
        "continuous_evolution": continuous_evolution,
        "stop_reason": stop_reason,
        "elapsed_sec": elapsed,
        "budget": {
            "planned": len(depth1_plan),
            "selected": len(executed_results) if execute else len(depth1_plan),
            "actual": len(executed_results),
            "executed": sum(1 for r in executed_results if r["facts"].get("injection_performed")),
            "depth1_executed": depth1_completed_now,
            "depth2_executed": depth2_executed_now,
            "depth3_executed": depth3_executed_now,
            "turbo_batches_executed": turbo_batches_executed,
            "turbo_steps_executed": turbo_steps_executed,
            "turbo_isolated_confirmations": turbo_isolated_confirmations,
            "turbo_template_miss_count": turbo_template_miss_count,
            "effective_cases_per_min": round((len(executed_results) / elapsed) * 60.0, 2) if elapsed > 0 else 0.0,
        },
        "formal_root_cause_count": ledger.formal_root_cause_count,
        "differential_count": len(differentials),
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
        "differentials": differentials,
        "abort": None,
        "candidate_stop": (
            {"stop_reason": stop_reason, "candidate_count": ledger_dict["candidate_count"]}
            if stop_reason in ("candidate_found", "anomaly_found")
            else None
        ),
    }
    _atomic_json(out / "report.json", report)
    return report


def replay_s5_capsule(
    capsule_path: Path,
    *,
    output_dir: Path,
    domain_id: int,
    carrier=None,
) -> dict[str, Any]:
    """Replay a persisted S5 wire capsule (Depth-1 or Depth-2+) on a fresh ROS domain."""
    cap_path = Path(capsule_path).resolve()
    capsule = json.loads(cap_path.read_text(encoding="utf-8"))
    if capsule.get("schema") != S5_CAPSULE_SCHEMA:
        raise ValueError(f"unsupported S5 capsule schema: {capsule.get('schema')}")

    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s5(registry, carrier=carrier)
    target_id = capsule["target_id"]
    target = registry.get_target(target_id)
    services = registry.get_services(target_id)

    saved_prepared = dict(capsule.get("prepared") or {})
    nonce = f"replay_{uuid.uuid4().hex[:8]}"
    params = {
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "capabilities": list(capsule.get("capabilities") or []),
        "msg_type": capsule.get("msg_type", saved_prepared.get("msg_type", "String")),
        "expect_invalid": capsule.get("expect_invalid", saved_prepared.get("expect_invalid", True)),
        "reliability": capsule.get("reliability", "reliable"),
        "mode": capsule.get("mode", saved_prepared.get("mode", "single_shot")),
        "pub_rmw": capsule.get("pub_rmw", capsule["rmw"]),
        "sub_rmw": capsule.get("sub_rmw", capsule["rmw"]),
        "pub_variant": capsule.get("pub_variant", saved_prepared.get("pub_variant", "normal")),
        "nonce": nonce,
        "topic": f"/r2f_s5_{nonce}",
    }
    if "mutation_spec" in saved_prepared:
        params["mutation_spec"] = dict(saved_prepared["mutation_spec"])

    scenario = compile_scenario(
        target,
        rmw=capsule["rmw"],
        arm="mutated",
        repeat=0,
        seed=int(capsule.get("seed", 0)),
        parameters=params,
    )
    prepared = services.mutation_provider.prepare(scenario)
    exec_ctx: dict[str, Any] = {
        "output_dir": str(out),
        "rmw": capsule["rmw"],
        "pub_rmw": capsule.get("pub_rmw", capsule["rmw"]),
        "sub_rmw": capsule.get("sub_rmw", capsule["rmw"]),
        "domain_id": int(domain_id),
        "ros_setup": capsule.get("ros_setup", "/opt/ros/jazzy/setup.bash"),
        "sub_duration_sec": float(capsule.get("sub_duration_sec", 3.6)),
    }
    if capsule.get("idl_overlay_setup"):
        exec_ctx["idl_overlay_setup"] = capsule["idl_overlay_setup"]
    if capsule.get("malloc_perturb") is not None:
        exec_ctx["malloc_perturb"] = capsule["malloc_perturb"]

    raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
    facts = services.fact_producer.produce(raw_bundle)
    verdict = services.oracle.evaluate(scenario, facts)

    orig_verdict = capsule["original_verdict"]
    comparison_matches = (
        verdict.get("verdict") == orig_verdict.get("verdict")
        and verdict.get("rule_id") == orig_verdict.get("rule_id")
    )
    real_exec = bool(facts.get("injection_performed"))
    status = "pass" if (real_exec and comparison_matches) else "fail_divergence"

    report_path = out / "replay-report.json"
    report = {
        "schema": S5_REPLAY_SCHEMA,
        "status": status,
        "capsule_path": str(cap_path),
        "capsule_sha256": _sha256_file(cap_path),
        "target_id": target_id,
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "msg_type": capsule.get("msg_type"),
        "rmw": capsule["rmw"],
        "original_domain_id": capsule.get("original_domain_id"),
        "replay_domain_id": int(domain_id),
        "fresh_domain": int(domain_id) != capsule.get("original_domain_id"),
        "real_ros_execution": real_exec,
        "comparison_matches_original": comparison_matches,
        "original_verdict": orig_verdict,
        "replay_verdict": verdict,
        "replay_facts": facts,
        "raw_path": raw_bundle["raw_path"],
        "raw_sha256": raw_bundle["raw_sha256"],
        "report_path": str(report_path),
    }
    _atomic_json(report_path, report)
    return report


def audit_s5_replay(report_path: Path) -> dict[str, Any]:
    """Read-only verification audit of a persisted S5 replay-report.json."""
    rp = Path(report_path).resolve()
    data = json.loads(rp.read_text(encoding="utf-8"))
    errors: list[str] = []
    if data.get("schema") != S5_REPLAY_SCHEMA:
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
        "schema": "r2f.s5-wire-replay-audit/v1",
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
