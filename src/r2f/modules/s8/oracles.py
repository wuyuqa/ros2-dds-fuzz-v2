"""Objective 7-rule blackbox oracle and root-cause candidate key derivation for S8."""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from r2f.core.pipeline import CandidateKey, make_candidate_key

RULE_SIGNAL_CRASH = "lifecycle.process_signal_crash"
RULE_EXECUTOR_DEADLOCK = "lifecycle.executor_or_teardown_deadlock"
RULE_CALLBACK_VIOLATION = "lifecycle.callback_count_or_order_violation"
RULE_SERVICE_ACTION_VIOLATION = "lifecycle.service_action_state_violation"
RULE_API_CONTRACT_CORRUPT = "lifecycle.api_contract_or_error_state_corrupt"
RULE_RESOURCE_LEAK = "lifecycle.resource_handle_or_memory_leak"
RULE_CROSS_RMW_DIFF = "lifecycle.cross_rmw_differential"

_VALID_GOAL_STATUSES = {0, 1, 2, 3, 4, 5, 6}


class S8Oracle:
    """Evaluates S8 facts strictly after precondition gating."""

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
        stderr_tail = str(facts.get("target_stderr_tail") or "")
        unhandled = list(facts.get("unhandled_errors") or [])
        exec_mode = str(facts.get("executor_mode") or "single_threaded")

        # 1. Fatal signal crash (SIGSEGV / SIGABRT / SIGBUS / SIGILL / SIGFPE), excluding timeout SIGKILL
        if (not target_to) and (target_sig is not None or (isinstance(target_rc, int) and target_rc < 0)):
            sig_label = target_sig or f"rc_{target_rc}"
            return {
                "verdict": "anomaly",
                "rule_id": RULE_SIGNAL_CRASH,
                "severity": "critical",
                "candidate_eligible": True,
                "failure_bucket": f"signal_crash:{sig_label}:{exec_mode}",
                "reason": f"Target ROS 2 node crashed with {sig_label} (executor={exec_mode}).",
            }

        # 2. Uncaught callback/event-handler exception (e.g. InvalidHandle inside EventsExecutor / EventHandler.take_data)
        if any("InvalidHandle" in e for e in unhandled) or "InvalidHandle" in stderr_tail:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_CALLBACK_VIOLATION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"event_handler_invalid_handle:{exec_mode}",
                "reason": (
                    f"Uncaught InvalidHandle during {exec_mode} QoS/EventHandler callback dispatch "
                    "upon entity destruction."
                ),
            }

        if unhandled or (isinstance(target_rc, int) and target_rc != 0 and not target_to):
            err_head = unhandled[0].split(":", 2)[0] if unhandled else f"exit_{target_rc}"
            return {
                "verdict": "anomaly",
                "rule_id": RULE_CALLBACK_VIOLATION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"unhandled_callback_exception:{err_head}:{exec_mode}",
                "reason": f"Target node raised unhandled callback/executor error ({unhandled[:1] or stderr_tail[-160:]}).",
            }

        # 3. Executor / WaitSet / teardown deadlock or complete post-stimulus unresponsiveness
        if target_to or facts.get("post_health_op_ok") is False:
            bucket = f"deadlock_or_hang:{'teardown_timeout' if target_to else 'op_unresponsive'}:{exec_mode}"
            return {
                "verdict": "anomaly",
                "rule_id": RULE_EXECUTOR_DEADLOCK,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": bucket,
                "reason": (
                    f"Target node deadlocked or hung (timed_out={target_to}, "
                    f"post_health_op_ok={facts.get('post_health_op_ok')}, executor={exec_mode})."
                ),
            }

        # 4. Callback count conservation & message_lost overflow checks
        if facts.get("message_lost_overflow"):
            return {
                "verdict": "anomaly",
                "rule_id": RULE_CALLBACK_VIOLATION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "message_lost_counter_overflow",
                "reason": f"message_lost callback reported overflowed/negative counts: {facts.get('message_lost_events')[:4]}.",
            }

        if int(facts.get("entity_generation", 1)) == 1 and bool(facts.get("lifecycle_active", True)):
            sub_ev = list(facts.get("sub_matched_events") or [])
            pub_ev = list(facts.get("pub_matched_events") or [])
            sub_neg = any(len(x) >= 3 and int(x[2]) < 0 for x in sub_ev)
            pub_neg = any(len(x) >= 3 and int(x[2]) < 0 for x in pub_ev)
            sub_final = int(facts.get("sub_matched_final_current", 0))
            pub_final = int(facts.get("pub_matched_final_current", 0))
            if sub_neg or pub_neg or sub_final != 0 or pub_final != 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_CALLBACK_VIOLATION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": f"matched_count_non_conservation:sub={sub_final}:pub={pub_final}",
                    "reason": (
                        f"Matched callback failed zero-conservation after all external peers exited "
                        f"(sub_final={sub_final}, pub_final={pub_final})."
                    ),
                }

        # 5. Service / Action state-machine violations
        dup_res = list(facts.get("duplicate_goal_results") or [])
        if "timeout" in dup_res:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_SERVICE_ACTION_VIOLATION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "action_send_goal_duplicate_uuid_dropped_response",
                "reason": (
                    f"ActionServer silently dropped SendGoal service response on duplicate goal_id UUID "
                    f"(results={dup_res}, executor={exec_mode})."
                ),
            }

        bad_statuses = [s for s in (facts.get("action_race_statuses") or []) if int(s) not in _VALID_GOAL_STATUSES]
        if bad_statuses or facts.get("post_health_action_ok") is False:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_SERVICE_ACTION_VIOLATION,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"action_state_or_post_health_fail:{exec_mode}",
                "reason": (
                    f"ActionServer state/health violation (bad_statuses={bad_statuses}, "
                    f"post_health_action_ok={facts.get('post_health_action_ok')})."
                ),
            }

        # 6. SampleInfo wire INFO_TS corruption / packet drop & dynamic filter recovery corruption
        corrupt_ts = list(facts.get("corrupted_timestamps") or [])
        if corrupt_ts:
            first_defect = corrupt_ts[0].get("defect", "timestamp_corrupt")
            return {
                "verdict": "anomaly",
                "rule_id": RULE_API_CONTRACT_CORRUPT,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": f"info_ts_sample_info_overflow:{first_defect}",
                "reason": f"RTPS INFO_TS -> SampleInfo.source_timestamp arithmetic overflow/corruption: {corrupt_ts}.",
            }

        if facts.get("info_ts_valid_sample_dropped"):
            return {
                "verdict": "anomaly",
                "rule_id": RULE_API_CONTRACT_CORRUPT,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": "info_ts_time_infinite_valid_data_dropped",
                "reason": (
                    "RTPS packet carrying standard TIME_INFINITE (0x7FFFFFFF, 0xFFFFFFFF) INFO_TS header "
                    "was rejected as malformed, dropping the valid DATA sample."
                ),
            }

        if "external_filter_reconfig_race" in (facts.get("steps_executed") or []):
            rx_samples = list(facts.get("rx_samples") or [])
            if "HEALTH_FILTER_OK" not in rx_samples and int(facts.get("rx_count", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_API_CONTRACT_CORRUPT,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "dynamic_cft_recovery_broken",
                    "reason": "Subscription ceased delivering matching samples after external dynamic CFT error/reset.",
                }

        # 7. Resource handle or memory leak
        rss_kb = int(facts.get("rss_delta_kb", 0))
        fd_delta = int(facts.get("fd_delta", 0))
        if rss_kb >= 65536 or fd_delta >= 48:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_RESOURCE_LEAK,
                "severity": "medium",
                "candidate_eligible": True,
                "failure_bucket": f"resource_spike:rss_mb={rss_kb // 1024}:fd={fd_delta}",
                "reason": f"Excessive resource growth observed (rss_delta_kb={rss_kb}, fd_delta={fd_delta}).",
            }

        return {
            "verdict": "pass",
            "rule_id": None,
            "severity": "none",
            "candidate_eligible": False,
            "failure_bucket": "none",
            "reason": "All S8 lifecycle, callback, session, and resource invariants held.",
        }


def derive_s8_candidate_key(facts: Mapping[str, Any], verdict: Mapping[str, Any]) -> CandidateKey:
    return make_candidate_key(
        module_id="s8",
        rmw=str(facts.get("rmw") or "unknown"),
        rule_id=str(verdict.get("rule_id") or "none"),
        failure_bucket=str(verdict.get("failure_bucket") or "unknown"),
        operator_chain=str(facts.get("operator_chain") or facts.get("operator_id") or "unknown"),
        msg_type=str(facts.get("executor_mode") or "single_threaded"),
        delivery_signature=f"rx={facts.get('rx_count', 0)}:tr={facts.get('transitions', 0)}",
    )


def evaluate_s8_cross_rmw_differential(executed_results: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Identify Depth-1 operators where Fast DDS and Cyclone DDS diverge on verdict/rule_id."""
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
                "outcomes": {r: {"verdict": v, "rule_id": rl} for r, (v, rl) in outcomes.items()},
                "reason": f"Cross-RMW S8 differential on {op_id}: {outcomes}",
            })
    return diffs
