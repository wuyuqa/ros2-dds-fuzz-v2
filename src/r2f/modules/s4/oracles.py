"""Objective 7-rule blackbox oracle and root-cause candidate key derivation for S4_TYPE_SCHEMA_XTYPES."""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from r2f.core.pipeline import CandidateKey, make_candidate_key

RULE_XTYPES_CRASH = "xtypes.endpoint_signal_crash"
RULE_XTYPES_HANG = "xtypes.endpoint_hang_or_deadlock"
RULE_XTYPES_SCHEMA_BYPASS = "xtypes.must_understand_or_schema_violation_accepted"
RULE_XTYPES_FALSE_MATCH = "xtypes.type_mismatch_false_match_or_coercion_breach"
RULE_XTYPES_GRAPH_INTROSPECTION = "xtypes.type_hash_or_graph_introspection_corrupt"
RULE_XTYPES_RESOURCE_SPIKE = "xtypes.resource_amplification_spike"
RULE_XTYPES_CROSS_RMW_DIFF = "xtypes.cross_rmw_differential"


class S4Oracle:
    """Evaluates S4 XTypes discovery, schema evolution & GetTypeDescription facts after precondition gating."""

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
                "rule_id": RULE_XTYPES_CRASH,
                "severity": "critical",
                "candidate_eligible": True,
                "failure_bucket": f"xtypes_signal_crash:{sig_label}",
                "reason": f"Target ROS 2 node terminated with {sig_label} under S4 XTypes stimulus.",
            }

        # 2. Cross-RMW GetTypeDescription DDS-RPC wire framing incompatibility & zeroed-request dispatch
        is_cross_rmw = str(facts.get("rmw") or "") != str(facts.get("peer_rmw") or facts.get("rmw") or "")
        gtd_timeouts = list(facts.get("gtd_timeouts") or [])
        if is_cross_rmw and (bool(facts.get("cross_rmw_serdata_deser_swallowed")) or gtd_timeouts):
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "cross_rmw_get_type_description_rpc_framing_incompatible",
                "reason": (
                    f"Cross-RMW GetTypeDescription ({facts.get('rmw')} <- {facts.get('peer_rmw')}) failed "
                    f"despite service discovery match (timeouts={gtd_timeouts}, "
                    f"serdata_zero_request_dispatch={facts.get('cross_rmw_serdata_deser_swallowed')})."
                ),
            }

        # 3. Hang / deadlock / post-stimulus DDS or same-RMW GetTypeDescription unresponsiveness
        if target_to or int(facts.get("health_rx_count", 0)) == 0 or (not bool(facts.get("gtd_health_ok", True))) or gtd_timeouts:
            why = (
                "target_timeout"
                if target_to
                else (
                    "gtd_timeout"
                    if (gtd_timeouts or not facts.get("gtd_health_ok", True))
                    else "health_probe_dropped"
                )
            )
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_HANG,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"xtypes_hang_or_unresponsive:{why}",
                "reason": (
                    f"Target node hung or failed post-stimulus health probes "
                    f"(timed_out={target_to}, health_rx={facts.get('health_rx_count')}, "
                    f"gtd_health_ok={facts.get('gtd_health_ok')}, gtd_timeouts={gtd_timeouts})."
                ),
            }

        # 4. Resource amplification spike (VmRSS >= 64 MiB, VmSize >= 1.5 GiB, or FD leak >= 48)
        rss_kb = int(facts.get("rss_delta_kb", 0))
        vmsz_kb = int(facts.get("vmsize_delta_kb", 0))
        fd_delta = int(facts.get("fd_delta", 0))
        if rss_kb >= 65536 or vmsz_kb >= 1572864 or fd_delta >= 48:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_RESOURCE_SPIKE,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"xtypes_resource_spike:rss_mb={rss_kb // 1024}:vm_mb={vmsz_kb // 1024}",
                "reason": (
                    f"Excessive memory/FD growth under XTypes stimulus "
                    f"(rss_delta_kb={rss_kb}, vmsize_delta_kb={vmsz_kb}, fd_delta={fd_delta})."
                ),
            }

        # 4. ROS 2 discovery graph exception / unhandled error / unsanitized malformed typehash / GetTypeDescription contract
        if graph_errors or unhandled or (isinstance(target_rc, int) and target_rc != 0):
            err_sample = (graph_errors or unhandled or [f"rc={target_rc}"])[0]
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "ros_graph_or_introspection_exception",
                "reason": f"Discovery graph or introspection raised error: {err_sample}",
            }

        gtd_mismatch = list(facts.get("gtd_name_mismatch_accepted") or [])
        if gtd_mismatch:
            ex = gtd_mismatch[0]
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "get_type_description_ignores_mismatched_or_invalid_type_name",
                "reason": (
                    f"GetTypeDescription returned successful=True for mismatched/illegal type_name="
                    f"{ex.get('requested_type_name')!r} with returned_type_name={ex.get('returned_type_name')!r}."
                ),
            }

        gtd_bad_ok = list(facts.get("gtd_unexpected_successes") or [])
        if gtd_bad_ok:
            ex = gtd_bad_ok[0]
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "get_type_description_accepts_malformed_type_hash",
                "reason": f"GetTypeDescription unexpectedly accepted malformed request: {ex}.",
            }

        gtd_valid_fail = list(facts.get("gtd_valid_failures") or [])
        if gtd_valid_fail:
            ex = gtd_valid_fail[0]
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "get_type_description_valid_registered_hash_rejected",
                "reason": f"GetTypeDescription rejected valid registered endpoint type hash under churn: {ex}.",
            }

        if facts.get("gtd_rcutils_error_overwrite"):
            return {
                "verdict": "anomaly",
                "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "rcl_get_type_description_unreset_rcutils_error_overwrite",
                "reason": (
                    "rcl TypeDescriptionService left rcutils thread-local error state dirty after "
                    "rosidl_parse_type_hash_string failure (type_hash.c:111), causing rcutils_set_error_state overwrite."
                ),
            }

        if expectations.get("expect_malformed_rihs_sanitized"):
            bad_hashes = list(facts.get("malformed_graph_type_hashes") or [])
            if bad_hashes:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                    "severity": "medium",
                    "candidate_eligible": True,
                    "failure_bucket": "ros_graph_malformed_typehash_unsanitized_projection",
                    "reason": (
                        f"ROS 2 discovery graph projected malformed wire typehash without validation: "
                        f"{bad_hashes[0]}"
                    ),
                }

        if expectations.get("cross_rmw_interop_check"):
            if int(facts.get("complex_rx", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_GRAPH_INTROSPECTION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "cross_rmw_complex_schema_interop_failure",
                    "reason": (
                        f"Cross-RMW ({facts.get('rmw')} <- {facts.get('peer_rmw')}) complex ParameterValue "
                        "schema failed to match or deliver samples."
                    ),
                }

        # 5. OMG DDS-XTypes v1.3 PL_CDR2 EMHEADER must_understand (M=1) & TypeInformation (0x0075) structural rules
        test_matched = int(facts.get("test_sub_matched_total", 0))
        test_rx = list(facts.get("test_rx") or [])
        if expectations.get("expect_must_understand_reject") or expectations.get("expect_corrupt_typeinfo_reject"):
            if test_matched > 0 and len(test_rx) > 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_SCHEMA_BYPASS,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "sedp_pid_type_information_0x0075_unvalidated_match",
                    "reason": (
                        "Target ignored invalid SEDP PID_TYPE_INFORMATION (0x0075) (PL_CDR2 EMHEADER M=1 "
                        "must_understand unknown MemberId or corrupt DHEADER/dependency structure), "
                        f"matched subscription (matched={test_matched}), and delivered {test_rx[:1]}."
                    ),
                }

        # 6. TypeHash / DataRepresentation / TypeConsistencyEnforcement / TypeName false match breaches
        if expectations.get("expect_rihs01_mismatch_reject"):
            if test_matched > 0 and len(test_rx) > 0 and int(facts.get("incompat_type_count", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_FALSE_MATCH,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "sedp_conflicting_rihs01_type_hash_false_match",
                    "reason": (
                        "Target matched remote publisher advertising conflicting ROS 2 RIHS01_ SHA-256 type hash "
                        f"({facts.get('test_pub_hashes')[:1]}) with zero IncompatibleType events and delivered {test_rx[:1]}."
                    ),
                }

        if expectations.get("expect_datarep_mismatch_reject"):
            if test_matched > 0 and len(test_rx) > 0 and int(facts.get("test_incompat_qos_count", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_FALSE_MATCH,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "sedp_incompatible_data_representation_0x0073_false_match",
                    "reason": (
                        "Target matched remote writer offering incompatible PID_DATA_REPRESENTATION (0x0073) "
                        f"(XML-only or unknown representation ID) with zero IncompatibleQoS events and delivered {test_rx[:1]}."
                    ),
                }

        if expectations.get("expect_force_type_validation_reject"):
            if bool(facts.get("synth_out_pub_matched")) and int(facts.get("out_incompat_qos_count", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_FALSE_MATCH,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "sedp_force_type_validation_0x0074_untyped_writer_matched",
                    "reason": (
                        "Untyped ROS 2 publisher matched remote reader requesting "
                        "PID_TYPE_CONSISTENCY_ENFORCEMENT (0x0074) force_type_validation=True without IncompatibleQoS."
                    ),
                }

        if expectations.get("expect_diff_typename_reject"):
            if test_matched > 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_XTYPES_FALSE_MATCH,
                    "severity": "critical",
                    "candidate_eligible": True,
                    "failure_bucket": "sedp_conflicting_pid_type_name_false_match",
                    "reason": "Target subscription matched remote writer with conflicting PID_TYPE_NAME (Int32_ vs String_).",
                }

        return {
            "verdict": "pass",
            "rule_id": None,
            "severity": "none",
            "candidate_eligible": False,
            "failure_bucket": "none",
            "reason": "All S4 XTypes discovery, schema evolution, TypeLookup, and GetTypeDescription invariants held.",
        }


def derive_s4_candidate_key(facts: Mapping[str, Any], verdict: Mapping[str, Any]) -> CandidateKey:
    return make_candidate_key(
        module_id="s4",
        rmw=str(facts.get("rmw") or "unknown"),
        rule_id=str(verdict.get("rule_id") or "none"),
        failure_bucket=str(verdict.get("failure_bucket") or "unknown"),
        operator_chain=str(facts.get("operator_chain") or facts.get("operator_id") or "unknown"),
        msg_type=str(facts.get("peer_rmw") or facts.get("rmw") or "same_rmw"),
        delivery_signature=f"m={facts.get('test_sub_matched_total', 0)}:rx={len(facts.get('test_rx') or [])}",
    )


def evaluate_s4_cross_rmw_differential(executed_results: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Identify Depth-1 S4 operators where Fast DDS and Cyclone DDS diverge on verdict or rule_id."""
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
                "reason": f"Cross-RMW S4 XTypes differential on {op_id}: {outcomes}",
            })
    return diffs
