"""Objective 7-rule blackbox oracle and root-cause candidate key derivation for S2_QOS_POLICY_HISTORY_RESOURCE."""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from r2f.core.pipeline import CandidateKey, make_candidate_key

RULE_QOS_CRASH = "qos.endpoint_signal_crash"
RULE_QOS_RXO_PARTITION = "qos.rxo_compatibility_or_partition_isolation_breach"
RULE_QOS_OWNERSHIP_STRENGTH = "qos.ownership_strength_arbitration_violation"
RULE_QOS_INCONSISTENT_LIMITS = "qos.inconsistent_history_resource_limits_accepted"
RULE_QOS_HISTORY_RETENTION = "qos.history_retention_or_late_joiner_count_mismatch"
RULE_QOS_INSTANCE_OOM_LEAK = "qos.instance_or_resource_allocation_oom_leak"
RULE_QOS_CROSS_RMW_DIFF = "qos.cross_rmw_differential"


class S2Oracle:
    """Evaluates S2 QoS compatibility, OwnershipStrength, History x ResourceLimits & Keyed-Instance facts."""

    def evaluate(self, scenario, facts: Mapping[str, Any]) -> dict[str, Any]:
        if not facts.get("preconditions_passed"):
            reason = (facts.get("precondition_report") or {}).get("failure_reason") or "preconditions_unmet"
            return {
                "verdict": "inconclusive",
                "rule_id": None,
                "severity": "none",
                "candidate_eligible": False,
                "failure_bucket": "precondition_unmet",
                "reason": f"Precondition gate unmet: {reason}",
            }

        target_sig = facts.get("target_signal")
        target_rc = facts.get("target_returncode")
        target_to = bool(facts.get("target_timed_out"))
        unhandled = list(facts.get("unhandled_errors") or [])
        graph_errors = list(facts.get("graph_errors") or [])
        expectations = dict(facts.get("oracle_expectations") or {})

        # 1. Fatal signal crash (SIGSEGV / SIGABRT / SIGBUS / SIGILL / SIGFPE)
        if (not target_to) and (target_sig is not None or (isinstance(target_rc, int) and target_rc < 0)):
            sig_label = target_sig or f"rc_{target_rc}"
            return {
                "verdict": "anomaly",
                "rule_id": RULE_QOS_CRASH,
                "severity": "critical",
                "candidate_eligible": True,
                "failure_bucket": f"qos_signal_crash:{sig_label}",
                "reason": f"Target ROS 2 node terminated with {sig_label} under S2 QoS/ResourceLimits stimulus.",
            }

        # 2. Target hang / post-stimulus unresponsiveness
        if target_to or int(facts.get("health_rx_count", 0)) == 0:
            why = "target_timeout" if target_to else "post_stimulus_health_probe_dropped"
            return {
                "verdict": "anomaly",
                "rule_id": RULE_QOS_HISTORY_RETENTION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"qos_hang_or_unresponsive:{why}",
                "reason": (
                    f"Target node hung or dropped post-stimulus health probes "
                    f"(timed_out={target_to}, health_rx={facts.get('health_rx_count')})."
                ),
            }

        # 3. Instance / Resource allocation memory OOM spike or FD leak or unhandled runtime error
        rss_kb = int(facts.get("rss_delta_kb", 0))
        vmsz_kb = int(facts.get("vmsize_delta_kb", 0))
        fd_delta = int(facts.get("fd_delta", 0))
        if rss_kb >= 65536 or vmsz_kb >= 1572864 or fd_delta >= 48 or unhandled or graph_errors:
            why = (
                f"unhandled_error:{(unhandled or graph_errors)[0]}"
                if (unhandled or graph_errors)
                else f"rss_mb={rss_kb // 1024}:vm_mb={vmsz_kb // 1024}:fd={fd_delta}"
            )
            return {
                "verdict": "anomaly",
                "rule_id": RULE_QOS_INSTANCE_OOM_LEAK,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"qos_instance_or_resource_spike:{why[:56]}",
                "reason": (
                    f"Excessive memory/FD growth or runtime error under S2 QoS/instance stimulus "
                    f"(rss_delta_kb={rss_kb}, vmsize_delta_kb={vmsz_kb}, fd_delta={fd_delta}, "
                    f"errors={unhandled or graph_errors})."
                ),
            }

        # 4. EXCLUSIVE OwnershipStrength multi-writer arbitration violation
        if expectations.get("check_exclusive_strength_arbitration") and bool(facts.get("xml_exclusive_active_on_rmw")):
            if bool(facts.get("low_strength_delivered_while_high_live")):
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_QOS_OWNERSHIP_STRENGTH,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "exclusive_ownership_low_strength_preempted_live_high_writer",
                    "reason": (
                        "EXCLUSIVE Ownership subscriber delivered sample from lower-OwnershipStrength writer (10) "
                        "while higher-strength writer (50) was alive and active."
                    ),
                }

        # 5. Inconsistent History x ResourceLimits silent truncation & CFT >100 expression parameter bounds
        if expectations.get("check_xml_inconsistent_resource_limits") and facts.get("rmw") == "rmw_fastrtps_cpp":
            rejected = bool(facts.get("inconsistent_qos_rejected_cleanly"))
            decl_tl = int(facts.get("declared_tl_depth", 12))
            act_tl = int(facts.get("actual_tl_retained_count", 0))
            if (not rejected) and act_tl < decl_tl:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_QOS_INCONSISTENT_LIMITS,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "xml_inconsistent_resource_limits_silently_truncates_transient_local_depth",
                    "reason": (
                        f"RMW_FASTRTPS_USE_QOS_FROM_XML=1 accepted inconsistent History(depth={decl_tl}) > "
                        f"ResourceLimits(max_samples=4, max_samples_per_instance=3) without INCONSISTENT_POLICY "
                        f"error and silently truncated TRANSIENT_LOCAL retention to {act_tl}/{decl_tl} samples."
                    ),
                }

        if expectations.get("expect_cft_param_bounds"):
            over_100 = list(facts.get("cft_over_100_accepted") or [])
            under_100_rej = list(facts.get("cft_valid_100_rejected") or [])
            if over_100 or under_100_rej:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_QOS_INCONSISTENT_LIMITS,
                    "severity": "medium",
                    "candidate_eligible": True,
                    "failure_bucket": "cft_expression_parameter_100_limit_violation",
                    "reason": (
                        f"ContentFilteredTopic 100-parameter bound violated "
                        f"(over_100_accepted={over_100}, valid_99_100_rejected={under_100_rej})."
                    ),
                }

        # 6. History retention window & TRANSIENT_LOCAL late-joiner exact depth contract
        if expectations.get("expect_exact_tl_tail"):
            if not bool(facts.get("exact_tail_matched", True)):
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_QOS_HISTORY_RETENTION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "transient_local_keep_last_retention_window_mismatch",
                    "reason": (
                        f"TRANSIENT_LOCAL KEEP_LAST(depth={facts.get('declared_depth')}) delivered "
                        f"{facts.get('actual_tl_rx')} instead of expected tail {facts.get('expected_tail')}."
                    ),
                }

        if expectations.get("expect_keep_all_drain_ok"):
            pub_tot = int(facts.get("published_total", 0))
            rx_tot = int(facts.get("received_count", 0))
            if pub_tot > 0 and rx_tot == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_QOS_HISTORY_RETENTION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "keep_all_reliable_saturation_zero_delivery_wedge",
                    "reason": f"KEEP_ALL RELIABLE subscriber delivered 0/{pub_tot} samples under burst saturation.",
                }

        # 7. RxO Compatibility Matrix & Partition Isolation / Status Conformance (OMG DDS v1.4 §2.2.3)
        test_rx = list(facts.get("test_rx") or [])
        forbidden_tags = list(expectations.get("forbidden_rx_tags") or [])
        leaked_forbidden = [t for t in forbidden_tags if t in test_rx]
        if leaked_forbidden:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_QOS_RXO_PARTITION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"sedp_rxo_incompatible_writer_false_match:{leaked_forbidden[0]}",
                "reason": (
                    f"Target subscriber matched incompatible remote writer and delivered forbidden sample "
                    f"{leaked_forbidden[0]!r}."
                ),
            }

        if expectations.get("expect_sub_incompat_qos") and int(facts.get("sub_incompat_qos_count", 0)) == 0:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_QOS_RXO_PARTITION,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "sedp_rxo_missing_requested_incompatible_qos_event",
                "reason": "Target subscriber blocked incompatible remote writer but failed to fire IncompatibleQoS callback.",
            }

        if expectations.get("expect_partition_no_incompat_qos") and int(facts.get("sub_incompat_qos_count", 0)) > 0:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_QOS_RXO_PARTITION,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "partition_mismatch_spurious_incompatible_qos_invalid_policy",
                "reason": (
                    f"Target violated OMG DDS v1.4 §2.2.3.13 by firing spurious IncompatibleQoS event "
                    f"{facts.get('sub_incompat_qos')} on non-matching Partition."
                ),
            }

        if expectations.get("expect_reader_rxo_rejected"):
            pol_lbl = str(expectations.get("rxo_policy_label") or "rxo_reader_policy")
            leaked_out = int(facts.get("rxo_reader_out_samples", 0))
            pub_iq = int(facts.get("pub_incompat_qos_count", 0))
            if leaked_out > 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_QOS_RXO_PARTITION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": f"sedp_rxo_unvalidated_false_match:{pol_lbl}",
                    "reason": (
                        f"Publisher silently matched incompatible remote SEDP Reader ({pol_lbl}), fired "
                        f"{pub_iq} IncompatibleQoS events, and leaked {leaked_out} user samples."
                    ),
                }

        return {
            "verdict": "pass",
            "rule_id": None,
            "severity": "none",
            "candidate_eligible": False,
            "failure_bucket": "none",
            "reason": "All S2 QoS RxO compatibility, OwnershipStrength, History x ResourceLimits, and Keyed-Instance invariants held.",
        }


def derive_s2_candidate_key(facts: Mapping[str, Any], verdict: Mapping[str, Any]) -> CandidateKey:
    return make_candidate_key(
        module_id="s2",
        rmw=str(facts.get("rmw") or "unknown"),
        rule_id=str(verdict.get("rule_id") or "none"),
        failure_bucket=str(verdict.get("failure_bucket") or "unknown"),
        operator_chain=str(facts.get("operator_chain") or facts.get("operator_id") or "unknown"),
        msg_type=str(facts.get("qos_mode") or "standard_sedp_rxo_and_key_flood"),
        delivery_signature=f"rx={facts.get('test_rx_count', 0)}:out={facts.get('rxo_reader_out_samples', 0)}",
    )


def evaluate_s2_cross_rmw_differential(executed_results: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Identify Depth-1 S2 operators where Fast DDS and Cyclone DDS diverge on verdict or rule_id."""
    by_op: dict[str, dict[str, Mapping[str, Any]]] = {}
    for entry in executed_results:
        if int(entry.get("depth", 1)) != 1:
            continue
        facts = entry.get("facts") or {}
        if not facts.get("preconditions_passed"):
            continue
        op_id = str(entry.get("operator_id") or "")
        rmw = str(entry.get("rmw") or "")
        if op_id and rmw:
            by_op.setdefault(op_id, {})[rmw] = entry

    diffs: list[dict[str, Any]] = []
    for op_id, per_rmw in sorted(by_op.items()):
        if len(per_rmw) < 2:
            continue
        outcomes = {
            rmw: (
                str((e.get("verdict") or {}).get("verdict")),
                str((e.get("verdict") or {}).get("rule_id")),
                str((e.get("verdict") or {}).get("failure_bucket")),
            )
            for rmw, e in per_rmw.items()
        }
        if len(set(outcomes.values())) > 1:
            sample = next(iter(per_rmw.values()))
            diffs.append({
                "operator_id": op_id,
                "target_id": sample.get("target_id"),
                "family": sample.get("family"),
                "rmws": sorted(per_rmw.keys()),
                "outcomes": {
                    r: {"verdict": v, "rule_id": rl, "failure_bucket": fb}
                    for r, (v, rl, fb) in outcomes.items()
                },
                "reason": f"Cross-RMW S2 QoS/ResourceLimits differential on {op_id}: {outcomes}",
            })
    return diffs
