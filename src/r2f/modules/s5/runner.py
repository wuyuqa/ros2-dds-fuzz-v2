"""Lightweight exploratory runner and fresh-domain replay for S5_WIRE_CDR_PAYLOAD."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

from r2f.core.registry import Registry
from r2f.core.scenario import compile_scenario

from .module import register as register_s5
from .mutators import S5_OPERATORS, get_s5_operator
from .oracles import evaluate_cross_rmw_differential

S5_PROFILE_SCHEMA = "r2f.s5-fuzz-profile/v1"
S5_CAPSULE_SCHEMA = "r2f.s5-wire-capsule/v1"
S5_REPLAY_SCHEMA = "r2f.s5-wire-replay/v1"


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
    """Expand an S5 profile into an ordered list of (operator_id, rmw, reliability) cases."""
    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    operators = list(profile.get("operators") or sorted(S5_OPERATORS.keys()))
    reliabilities = list(profile.get("reliabilities") or ["reliable"])
    max_inputs = profile.get("budget", {}).get("max_inputs")

    cases: list[dict[str, Any]] = []
    # Breadth-first across operators and RMWs so cross-RMW pairs execute together.
    idx = 0
    for reliability in reliabilities:
        for operator_id in operators:
            op = get_s5_operator(operator_id)
            for rmw in rmws:
                cases.append({
                    "case_index": idx,
                    "operator_id": op.operator_id,
                    "family": op.family,
                    "target_id": op.target_id,
                    "msg_type": op.msg_type,
                    "expect_invalid": op.expect_invalid,
                    "rmw": rmw,
                    "reliability": reliability,
                    "seed": seed,
                })
                idx += 1
                if max_inputs is not None and len(cases) >= int(max_inputs):
                    return cases
    return cases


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
    source_manifest: Mapping[str, Any] | None = None,
    carrier=None,
) -> dict[str, Any]:
    """Execute or plan an S5 wire CDR fuzzing cycle via Registry + S5Module."""
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s5(registry, carrier=carrier)

    plan = build_s5_plan(profile, seed=seed)
    if max_inputs is not None:
        plan = plan[: int(max_inputs)]

    sub_duration = float(profile.get("runtime", {}).get("sub_duration_sec", 3.6))
    ros_setup = str(profile.get("runtime", {}).get("ros_setup", "/opt/ros/jazzy/setup.bash"))

    started = time.monotonic()
    executed_results: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    stop_reason = "execute_false_planned_only" if not execute else "plan_exhausted"

    if execute:
        for idx, item in enumerate(plan):
            if max_seconds is not None and (time.monotonic() - started) >= float(max_seconds):
                stop_reason = "wall_clock_cap_reached"
                break

            target_id = item["target_id"]
            target = registry.get_target(target_id)
            services = registry.get_services(target_id)

            safe_cycle = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in cycle_id[:8]).strip("_") or "s5"
            nonce = f"{safe_cycle}_{idx:03d}_{uuid.uuid4().hex[:6]}"
            scenario = compile_scenario(
                target,
                rmw=item["rmw"],
                arm="mutated",
                repeat=0,
                seed=seed,
                parameters={
                    "operator_id": item["operator_id"],
                    "reliability": item["reliability"],
                    "nonce": nonce,
                    "topic": f"/r2f_s5_{nonce}",
                },
            )
            if not services.carrier.accepts(scenario):
                raise RuntimeError(f"S5 carrier rejected scenario {target_id}")

            case_dir = out / "cases" / f"case-{idx:04d}-{item['operator_id'].replace('.', '_')}-{item['rmw']}"
            case_dir.mkdir(parents=True, exist_ok=True)
            case_domain = ((int(domain_id) + idx) % 100) + 100  # stay in 100..199 isolated netns

            prepared = services.mutation_provider.prepare(scenario)
            raw_bundle = services.carrier.apply(
                scenario,
                prepared,
                execution={
                    "output_dir": str(case_dir),
                    "rmw": item["rmw"],
                    "domain_id": case_domain,
                    "ros_setup": ros_setup,
                    "sub_duration_sec": sub_duration,
                },
            )
            facts = services.fact_producer.produce(raw_bundle)
            verdict = services.oracle.evaluate(scenario, facts)

            capsule_path = case_dir / "capsule.json"
            capsule = {
                "schema": S5_CAPSULE_SCHEMA,
                "module_id": "s5",
                "run_id": run_id,
                "cycle_id": cycle_id,
                "case_index": idx,
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "family": item["family"],
                "rmw": item["rmw"],
                "msg_type": item["msg_type"],
                "reliability": item["reliability"],
                "expect_invalid": item["expect_invalid"],
                "seed": seed,
                "original_domain_id": case_domain,
                "sub_duration_sec": sub_duration,
                "ros_setup": ros_setup,
                "prepared": prepared,
                "original_verdict": verdict,
                "original_facts": facts,
                "raw_path": raw_bundle["raw_path"],
                "raw_sha256": raw_bundle["raw_sha256"],
                "source_manifest": dict(source_manifest or {}),
            }
            _atomic_json(capsule_path, capsule)

            entry = {
                "case_index": idx,
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "family": item["family"],
                "rmw": item["rmw"],
                "reliability": item["reliability"],
                "domain_id": case_domain,
                "capsule_path": str(capsule_path),
                "raw_path": raw_bundle["raw_path"],
                "raw_sha256": raw_bundle["raw_sha256"],
                "facts": facts,
                "verdict": verdict,
            }
            executed_results.append(entry)

            if verdict.get("candidate_eligible"):
                candidates.append({
                    "candidate_id": f"s5-{idx:04d}-{item['operator_id']}-{item['rmw']}",
                    "module_id": "s5",
                    "target_id": target_id,
                    "operator_id": item["operator_id"],
                    "family": item["family"],
                    "rmw": item["rmw"],
                    "rule_id": verdict["rule_id"],
                    "severity": verdict.get("severity", "medium"),
                    "candidate_eligible": True,
                    "reason": verdict["reason"],
                    "capsule_path": str(capsule_path),
                    "raw_path": raw_bundle["raw_path"],
                    "raw_sha256": raw_bundle["raw_sha256"],
                    "injected_packet_hashes": facts.get("injected_packet_hashes", []),
                })
                if stop_on_candidate or stop_on_anomaly:
                    stop_reason = "candidate_found" if stop_on_candidate else "anomaly_found"
                    break

        # Cross-RMW differential check across executed pairs
        differentials = evaluate_cross_rmw_differential(executed_results)
        for diff in differentials:
            candidates.append({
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
            })
    else:
        differentials = []

    elapsed = round(time.monotonic() - started, 4)
    ledger = {
        "schema": "r2f.candidate-ledger/v1",
        "module_id": "s5",
        "run_id": run_id,
        "cycle_id": cycle_id,
        "profile_id": profile.get("profile_id"),
        "candidate_count": len(candidates),
        "candidates": candidates,
    }
    _atomic_json(out / "candidate_ledger.json", ledger)

    report = {
        "schema": "r2f.s5-cycle-report/v1",
        "module_id": "s5",
        "run_id": run_id,
        "cycle_id": cycle_id,
        "profile_id": profile.get("profile_id"),
        "execute": bool(execute),
        "stop_reason": stop_reason,
        "elapsed_sec": elapsed,
        "budget": {
            "planned": len(plan),
            "selected": len(executed_results) if execute else len(plan),
            "actual": len(executed_results),
            "executed": sum(1 for r in executed_results if r["facts"].get("injection_performed")),
        },
        "candidate_count": len(candidates),
        "differential_count": len(differentials),
        "candidate_ledger_path": str(out / "candidate_ledger.json"),
        "results": executed_results,
        "differentials": differentials,
        "abort": None,
        "candidate_stop": (
            {"stop_reason": stop_reason, "candidate_count": len(candidates)}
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
    """Replay a persisted S5 wire capsule on a fresh ROS domain and compare verdicts."""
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

    nonce = f"replay_{uuid.uuid4().hex[:8]}"
    scenario = compile_scenario(
        target,
        rmw=capsule["rmw"],
        arm="mutated",
        repeat=0,
        seed=int(capsule.get("seed", 0)),
        parameters={
            "operator_id": capsule["operator_id"],
            "reliability": capsule.get("reliability", "reliable"),
            "nonce": nonce,
            "topic": f"/r2f_s5_{nonce}",
        },
    )
    prepared = services.mutation_provider.prepare(scenario)
    raw_bundle = services.carrier.apply(
        scenario,
        prepared,
        execution={
            "output_dir": str(out),
            "rmw": capsule["rmw"],
            "domain_id": int(domain_id),
            "ros_setup": capsule.get("ros_setup", "/opt/ros/jazzy/setup.bash"),
            "sub_duration_sec": float(capsule.get("sub_duration_sec", 3.6)),
        },
    )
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
        "family": capsule["family"],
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
        "rmw": data.get("rmw"),
        "replay_domain_id": data.get("replay_domain_id"),
        "fresh_domain": data.get("fresh_domain"),
    }
