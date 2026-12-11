"""Objective anomaly oracles (6 canonical rules) & root-cause CandidateKey derivation for S5."""

from __future__ import annotations

from typing import Any, Mapping

from r2f.core.pipeline import CandidateKey, make_candidate_key

RULE_SIGNAL_CRASH = "wire.subscriber_signal_crash"
RULE_POST_MUTATION_DOS = "wire.post_mutation_dos"
RULE_UNINIT_OR_CORRUPT = "wire.uninitialized_or_corrupt_data"
RULE_RESOURCE_SPIKE = "wire.resource_exhaustion_spike"
RULE_CROSS_RMW_ROUNDTRIP = "wire.cross_rmw_roundtrip_mismatch"
RULE_MALFORMED_ACCEPTED = "wire.malformed_payload_accepted"
RULE_CROSS_RMW_DIFF = "wire.cross_rmw_differential"

RSS_SPIKE_THRESHOLD_KB = 65536  # >= 64 MiB single-case RSS surge
FD_SPIKE_THRESHOLD = 32


def _is_benign_valid_data_replaces_incomplete_frag(facts: Mapping[str, Any]) -> bool:
    """Return True when a clean full DATA safely replaces an incomplete DATA_FRAG on same SN.

    Under ``b5.frag_data_and_frag_same_sn``, we inject an incomplete DATA_FRAG followed by
    a valid full DATA carrying ``'COLLIDE_DATA_SAME_SN'`` on the same writerSN.
    Fast DDS exhibits a real defect (delivering truncated/uninitialized ``'EEEE...\\x02'``
    and hanging permanently -> ``S5-VULN-4``), whereas Cyclone DDS cleanly discards the
    incomplete fragments and delivers the valid ``'COLLIDE_DATA_SAME_SN'`` payload with
    zero corruption and healthy post-mutation probes.
    """
    if str(facts.get("operator_id") or "") != "b5.frag_data_and_frag_same_sn":
        return False
    if int(facts.get("corrupt_delivery_count", 0)) > 0 or int(facts.get("bound_violation_count", 0)) > 0:
        return False
    if facts.get("subscriber_timed_out") or not facts.get("health_probe_passed"):
        return False
    deliveries = facts.get("injected_deliveries") or []
    if not deliveries:
        return False
    return all(
        isinstance(d, Mapping)
        and d.get("value") == "COLLIDE_DATA_SAME_SN"
        and not d.get("bound_violated")
        for d in deliveries
    )


def _describe_malformed_delivery(facts: Mapping[str, Any]) -> str:
    deliveries = facts.get("injected_deliveries") or []
    first = deliveries[0] if deliveries else {}
    return (
        f"Invalid {facts.get('family')}/{facts.get('operator_chain') or facts.get('operator_id')} "
        f"wire payload was accepted and delivered to {facts.get('msg_type')} callback on "
        f"{facts.get('rmw')}: {first.get('repr', first)}"
    )


def derive_s5_candidate_key(
    facts: Mapping[str, Any],
    verdict: Mapping[str, Any],
) -> CandidateKey:
    """Map an S5 anomaly into a strict root-cause coarse_key and variant fine_key."""
    rule_id = str(verdict.get("rule_id") or "unknown")
    rmw = str(facts.get("rmw") or "unknown")
    msg_type = str(facts.get("msg_type") or "unknown")
    op_chain = str(facts.get("operator_chain") or facts.get("operator_id") or "unknown")
    mode = str(facts.get("mode", "single_shot"))
    submsgs = list(facts.get("injected_submessage_kinds") or [])
    is_frag = ("DATA_FRAG" in submsgs) or ("frag" in op_chain)
    deliveries = facts.get("injected_deliveries") or []
    first = deliveries[0] if deliveries else {}

    if rule_id == RULE_SIGNAL_CRASH:
        sig = str(facts.get("subscriber_signal") or f"rc_{facts.get('subscriber_returncode')}")
        kind = "DATA_FRAG" if is_frag else "DATA"
        bucket = f"crash:{sig}:{kind}"
        dsig = sig
    elif rule_id == RULE_UNINIT_OR_CORRUPT:
        if int(facts.get("bound_violation_count", 0)) > 0:
            if msg_type in ("NodeEntitiesInfo", "FieldType", "KeyedWString"):
                bucket = "corrupt:bounded_string_exceeded"
            else:
                bucket = "corrupt:bounded_sequence_exceeded"
            dsig = str(first.get("bound_detail") or "bound_exceeded")
        elif is_frag:
            bucket = "corrupt:frag_incomplete_uninit_leak"
            dsig = f"len={first.get('length')}_dos={not facts.get('health_probe_passed')}"
        else:
            bucket = f"corrupt:payload_corrupt:{msg_type}"
            dsig = str(first.get("repr", ""))[:48]
    elif rule_id == RULE_POST_MUTATION_DOS:
        health_n = int(facts.get("health_received_count", 0))
        timed_out = bool(facts.get("subscriber_timed_out"))
        if mode == "burst_stateful":
            bucket = "dos:burst_frag_pool_hang"
        elif is_frag and health_n == 0 and timed_out:
            bucket = "dos:frag_permanent_hang"
        elif is_frag and health_n > 0 and timed_out:
            bucket = "dos:frag_shutdown_hang"
        elif is_frag and health_n == 0:
            bucket = "dos:frag_health_drop"
        elif timed_out:
            bucket = "dos:data_hang"
        else:
            bucket = "dos:data_health_drop"
        dsig = f"health={health_n}_to={timed_out}"
    elif rule_id == RULE_RESOURCE_SPIKE:
        rss_d = facts.get("rss_delta_kb")
        fd_d = facts.get("fd_delta")
        metric = "rss" if (isinstance(rss_d, int) and rss_d >= RSS_SPIKE_THRESHOLD_KB) else "fd"
        bucket = f"resource:{metric}_spike:{mode}"
        dsig = f"rss_kb={rss_d}_fd={fd_d}"
    elif rule_id == RULE_CROSS_RMW_ROUNDTRIP:
        pub_rmw = str(facts.get("pub_rmw", "unknown"))
        sub_rmw = str(facts.get("sub_rmw", rmw))
        bucket = f"roundtrip:{pub_rmw}->{sub_rmw}:{msg_type}"
        dsig = str(facts.get("roundtrip_mismatch_reason") or "mismatch")[:48]
    elif rule_id == RULE_MALFORMED_ACCEPTED:
        val = first.get("value")
        if msg_type == "String" and val == "":
            # All truncated/overflowed string lengths that Cyclone DDS turns into '' share ONE root cause.
            bucket = "malformed:fabricated_empty_string"
            dsig = "empty_str"
        elif msg_type == "Bool" or "bool_non_canonical" in op_chain:
            bucket = "malformed:non_canonical_bool"
            dsig = f"bool={first.get('repr')}"
        elif "missing_nul" in op_chain or "one_no_nul" in op_chain:
            bucket = "malformed:missing_nul_string"
            dsig = f"len={first.get('length')}"
        elif "embedded_nul" in op_chain:
            bucket = "malformed:embedded_nul_truncated"
            dsig = f"len={first.get('length')}"
        elif "xcdr2" in op_chain or "dcdr2" in op_chain or "plcdr2" in op_chain or "dheader" in op_chain:
            bucket = "malformed:xcdr2_encap_accepted"
            dsig = str(first.get("repr", ""))[:40]
        elif "unknown_kind" in op_chain:
            bucket = "malformed:unknown_encap_accepted"
            dsig = "unk_encap"
        elif "key" in op_chain or "inline_qos" in op_chain:
            bucket = "malformed:key_or_iqos_accepted"
            dsig = str(first.get("repr", ""))[:40]
        elif msg_type in ("NodeEntitiesInfo", "FieldType", "SolidPrimitive", "ParameterDescriptor", "ParameterEvent", "DiagnosticArray", "UInt8MultiArray"):
            bucket = f"malformed:complex_corrupt_accepted:{msg_type}"
            dsig = str(first.get("repr", ""))[:40]
        else:
            bucket = f"malformed:accepted:{facts.get('family')}:{msg_type}"
            dsig = str(first.get("repr", ""))[:40]
    else:
        bucket = f"other:{facts.get('family')}"
        dsig = op_chain

    return make_candidate_key(
        module_id="s5",
        rmw=rmw,
        rule_id=rule_id,
        failure_bucket=bucket,
        operator_chain=op_chain,
        msg_type=msg_type,
        delivery_signature=dsig,
    )


class S5Oracle:
    """Oracle (`evaluate`) checking all 6 objective S5 anomaly rules with strict precondition gating."""

    def evaluate(self, scenario, facts: Mapping[str, Any]) -> dict[str, Any]:
        operator_id = facts.get("operator_id")
        family = facts.get("family")
        rmw = facts.get("rmw")
        target_id = facts.get("target_id") or getattr(scenario, "target_id", "wire.cdr_payload_bounds.fuzz_v1")

        # Precondition gate: tool/harness failure or missing baseline seed MUST be inconclusive.
        pre = facts.get("preconditions")
        pre_ok = (
            bool(pre.get("passed"))
            if isinstance(pre, Mapping)
            else (bool(facts.get("injection_performed")) and int(facts.get("seed_received_count", 0)) >= 1)
        )
        if not pre_ok:
            reason = (
                (pre.get("failure_reason") if isinstance(pre, Mapping) else None)
                or facts.get("harness_error")
                or facts.get("sniff_error")
                or facts.get("inject_error")
                or ("seed_not_received" if facts.get("injection_performed") else "template_not_captured")
            )
            return {
                "verdict": "inconclusive",
                "candidate_eligible": False,
                "rule_id": None,
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": reason,
            }

        # 1. Subscriber fatal signal crash (SIGSEGV / SIGABRT / SIGBUS / OOM)
        if facts.get("subscriber_signal_crash"):
            sig = facts.get("subscriber_signal") or f"rc={facts.get('subscriber_returncode')}"
            verdict = {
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
            verdict["candidate_key"] = derive_s5_candidate_key(facts, verdict).to_dict()
            return verdict

        # 2. Uninitialized memory leak / premature incomplete frag delivery / IDL bound violation
        if int(facts.get("corrupt_delivery_count", 0)) > 0 or int(facts.get("bound_violation_count", 0)) > 0:
            corrupt = (facts.get("bound_violations") or facts.get("corrupt_deliveries") or [{}])[0]
            extra_dos = (not facts.get("health_probe_passed")) or bool(facts.get("subscriber_timed_out"))
            verdict = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_UNINIT_OR_CORRUPT,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "also_caused_dos": extra_dos,
                "reason": (
                    f"Subscriber delivered corrupted/uninitialized or bound-violating {facts.get('msg_type')} "
                    f"payload on {rmw}: {corrupt.get('bound_detail') or corrupt.get('repr', corrupt)}"
                    + (" (and subsequently hung/failed health probes)" if extra_dos else "")
                ),
            }
            verdict["candidate_key"] = derive_s5_candidate_key(facts, verdict).to_dict()
            return verdict

        # 3. Subscriber permanently hung / unresponsive to post-mutation healthy probes (DoS)
        if facts.get("subscriber_timed_out") or not facts.get("health_probe_passed"):
            verdict = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_POST_MUTATION_DOS,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Subscriber stopped delivering healthy probes or hung after {operator_id} "
                    f"(health_received={facts.get('health_received_count')}, "
                    f"timed_out={facts.get('subscriber_timed_out')})."
                ),
            }
            verdict["candidate_key"] = derive_s5_candidate_key(facts, verdict).to_dict()
            return verdict

        # 4. Resource exhaustion spike (RSS >= 64 MiB or FD >= +32)
        rss_delta = facts.get("rss_delta_kb")
        fd_delta = facts.get("fd_delta")
        if (isinstance(rss_delta, int) and rss_delta >= RSS_SPIKE_THRESHOLD_KB) or (
            isinstance(fd_delta, int) and fd_delta >= FD_SPIKE_THRESHOLD
        ):
            verdict = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_RESOURCE_SPIKE,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Subscriber resource spike after {operator_id} on {rmw}: "
                    f"rss_delta_kb={rss_delta}, fd_delta={fd_delta}."
                ),
            }
            verdict["candidate_key"] = derive_s5_candidate_key(facts, verdict).to_dict()
            return verdict

        # 5. Cross-RMW positive round-trip mismatch
        if facts.get("roundtrip_mismatch_reason"):
            verdict = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_CROSS_RMW_ROUNDTRIP,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": f"{facts.get('pub_rmw')}->{facts.get('sub_rmw')}",
                "reason": str(facts["roundtrip_mismatch_reason"]),
            }
            verdict["candidate_key"] = derive_s5_candidate_key(facts, verdict).to_dict()
            return verdict

        # 6. Malformed / invalid wire payload accepted and delivered to ROS callback
        if facts.get("expect_invalid") and int(facts.get("injected_delivery_count", 0)) > 0:
            if _is_benign_valid_data_replaces_incomplete_frag(facts):
                return {
                    "verdict": "pass",
                    "candidate_eligible": False,
                    "rule_id": None,
                    "expected_protocol_behavior": "valid_data_replaces_incomplete_frag",
                    "target_id": target_id,
                    "operator_id": operator_id,
                    "family": family,
                    "rmw": rmw,
                    "outcome_class": "clean_data_recovery_health_ok",
                    "reason": (
                        f"Clean full DATA ('COLLIDE_DATA_SAME_SN') safely replaced incomplete DATA_FRAG "
                        f"on {rmw} with zero corruption and healthy probes."
                    ),
                }
            verdict = {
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
            verdict["candidate_key"] = derive_s5_candidate_key(facts, verdict).to_dict()
            return verdict

        # Clean pass
        accepted = int(facts.get("injected_delivery_count", 0)) > 0 or int(facts.get("probe_received_count", 0)) > 0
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
    """Compare same-operator outcomes across RMWs and emit secondary differential records."""
    by_operator: dict[str, list[Mapping[str, Any]]] = {}
    for entry in results:
        if entry.get("mode") == "cross_rmw_roundtrip":
            continue
        op = entry.get("operator_chain") or entry.get("operator_id")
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
            dos = (not bool(facts.get("health_probe_passed"))) or bool(facts.get("subscriber_timed_out"))
            corrupt = int(facts.get("corrupt_delivery_count", 0)) > 0
            deliveries = facts.get("injected_deliveries") or []
            sample_repr = deliveries[0].get("repr") if deliveries else None
            signatures[rmw] = {
                "verdict": verdict.get("verdict"),
                "rule_id": verdict.get("rule_id"),
                "accepted": accepted,
                "crashed": crashed,
                "dos": dos,
                "corrupt": corrupt,
                "sample_repr": sample_repr,
                "capsule_path": entry.get("capsule_path"),
                "raw_path": facts.get("raw_path"),
            }

        behavior_tuples = {
            (sig["accepted"], sig["crashed"], sig["dos"], sig["corrupt"]) for sig in signatures.values()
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
                "msg_type": first_entry.get("facts", {}).get("msg_type", "unknown"),
                "rmws": sorted(by_rmw.keys()),
                "per_rmw": signatures,
                "reason": (
                    f"Cross-RMW behavioral differential on {operator_id}: "
                    + ", ".join(
                        f"{rmw}(accepted={sig['accepted']}, crashed={sig['crashed']}, dos={sig['dos']}, corrupt={sig['corrupt']})"
                        for rmw, sig in signatures.items()
                    )
                ),
            })
    return differentials
