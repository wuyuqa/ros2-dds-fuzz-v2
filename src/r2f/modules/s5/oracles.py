"""Objective anomaly oracles for S5_WIRE_CDR_PAYLOAD (4 canonical signals)."""

from __future__ import annotations

from typing import Any, Mapping

RULE_SIGNAL_CRASH = "wire.subscriber_signal_crash"
RULE_POST_MUTATION_DOS = "wire.post_mutation_dos"
RULE_MALFORMED_ACCEPTED = "wire.malformed_payload_accepted"
RULE_CROSS_RMW_DIFF = "wire.cross_rmw_differential"


def _describe_malformed_delivery(facts: Mapping[str, Any]) -> str:
    deliveries = facts.get("injected_deliveries") or []
    first = deliveries[0] if deliveries else {}
    return (
        f"Invalid {facts.get('family')}/{facts.get('operator_id')} wire payload was accepted "
        f"and delivered to {facts.get('msg_type')} callback on {facts.get('rmw')}: "
        f"{first.get('repr', first)}"
    )


class S5Oracle:
    """Oracle (`evaluate`) checking crash, post-mutation DoS, and malformed delivery."""

    def evaluate(self, scenario, facts: Mapping[str, Any]) -> dict[str, Any]:
        operator_id = facts.get("operator_id")
        family = facts.get("family")
        rmw = facts.get("rmw")
        target_id = facts.get("target_id") or getattr(scenario, "target_id", "wire.cdr_payload_bounds.fuzz_v1")

        # Tool / harness failure or missing baseline seed must never masquerade as a SUT candidate.
        if not facts.get("injection_performed") or int(facts.get("seed_received_count", 0)) < 1:
            return {
                "verdict": "inconclusive",
                "candidate_eligible": False,
                "rule_id": None,
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    facts.get("harness_error")
                    or facts.get("sniff_error")
                    or facts.get("inject_error")
                    or ("seed_not_received" if facts.get("injection_performed") else "template_not_captured")
                ),
            }

        # 1. Subscriber fatal signal crash (SIGSEGV / SIGABRT / SIGBUS / OOM)
        if facts.get("subscriber_signal_crash"):
            sig = facts.get("subscriber_signal") or f"rc={facts.get('subscriber_returncode')}"
            return {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_SIGNAL_CRASH,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": f"Subscriber crashed with signal {sig} after wire mutation {operator_id}.",
            }

        # 2. Subscriber permanently hung / unresponsive to post-mutation healthy probes (DoS)
        if facts.get("subscriber_timed_out") or not facts.get("health_probe_passed"):
            return {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_POST_MUTATION_DOS,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Subscriber stopped delivering healthy probes after {operator_id} "
                    f"(health_received={facts.get('health_received_count')}, "
                    f"timed_out={facts.get('subscriber_timed_out')})."
                ),
            }

        # 3. Malformed / invalid wire payload accepted and delivered to ROS callback
        if facts.get("expect_invalid") and int(facts.get("injected_delivery_count", 0)) > 0:
            return {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_MALFORMED_ACCEPTED,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": _describe_malformed_delivery(facts),
            }

        # Clean pass
        accepted = int(facts.get("injected_delivery_count", 0)) > 0
        return {
            "verdict": "pass",
            "candidate_eligible": False,
            "rule_id": None,
            "target_id": target_id,
            "operator_id": operator_id,
            "family": family,
            "rmw": rmw,
            "outcome_class": "accepted_health_ok" if accepted else "rejected_health_ok",
            "reason": (
                "Valid wire payload accepted and health probes passed."
                if accepted
                else "Malformed wire payload cleanly rejected and health probes passed."
            ),
        }


def evaluate_cross_rmw_differential(results: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Compare same-operator outcomes across RMWs and emit rule #4 differentials.

    Flags when the exact same S5 wire mutation produces divergent acceptance,
    malformed callback delivery, DoS, or crash behavior across Fast DDS vs Cyclone DDS.
    """
    by_operator: dict[str, list[Mapping[str, Any]]] = {}
    for entry in results:
        op = entry.get("operator_id")
        if op:
            by_operator.setdefault(str(op), []).append(entry)

    differentials: list[dict[str, Any]] = []
    for operator_id, entries in sorted(by_operator.items()):
        by_rmw: dict[str, Mapping[str, Any]] = {}
        for entry in entries:
            rmw = str(entry.get("rmw", ""))
            facts = entry.get("facts") or {}
            if rmw and facts.get("injection_performed"):
                by_rmw[rmw] = entry
        if len(by_rmw) < 2:
            continue

        signatures: dict[str, dict[str, Any]] = {}
        for rmw, entry in sorted(by_rmw.items()):
            facts = entry["facts"]
            verdict = entry["verdict"]
            accepted = int(facts.get("injected_delivery_count", 0)) > 0
            crashed = bool(facts.get("subscriber_signal_crash"))
            dos = not bool(facts.get("health_probe_passed"))
            deliveries = facts.get("injected_deliveries") or []
            sample_repr = deliveries[0].get("repr") if deliveries else None
            signatures[rmw] = {
                "verdict": verdict.get("verdict"),
                "rule_id": verdict.get("rule_id"),
                "accepted": accepted,
                "crashed": crashed,
                "dos": dos,
                "sample_repr": sample_repr,
                "capsule_path": entry.get("capsule_path"),
                "raw_path": facts.get("raw_path"),
            }

        behavior_tuples = {
            (sig["accepted"], sig["crashed"], sig["dos"]) for sig in signatures.values()
        }
        if len(behavior_tuples) > 1:
            first_entry = next(iter(by_rmw.values()))
            differentials.append({
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_CROSS_RMW_DIFF,
                "severity": "medium",
                "target_id": first_entry.get("target_id"),
                "operator_id": operator_id,
                "family": first_entry.get("family"),
                "rmws": sorted(by_rmw.keys()),
                "per_rmw": signatures,
                "reason": (
                    f"Cross-RMW behavioral differential on {operator_id}: "
                    + ", ".join(
                        f"{rmw}(accepted={sig['accepted']}, crashed={sig['crashed']}, dos={sig['dos']})"
                        for rmw, sig in signatures.items()
                    )
                ),
            })
    return differentials
