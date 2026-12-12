"""Structured blackbox side-channel fact extraction and precondition gating for S8."""

from __future__ import annotations

from typing import Any, Mapping

from r2f.core.pipeline import PreconditionCheck, PreconditionReport


class S8FactProducer:
    """Extracts auditable lifecycle, callback, executor, timestamp & resource facts from raw S8 output."""

    def produce(self, raw_bundle: Mapping[str, Any]) -> dict[str, Any]:
        raw = raw_bundle.get("raw") if "raw" in raw_bundle else raw_bundle
        summary = dict(raw.get("target_summary") or {})
        receipt = dict(raw.get("peer_receipt") or {})
        proc = dict(raw.get("proc_metrics") or {})

        target_ready = bool(raw.get("target_ready"))
        peer_errors = list(receipt.get("peer_errors") or [])
        actions_sent = int(receipt.get("stimulus_actions_sent", 0))
        wire_sent = int(receipt.get("wire_packets_sent", 0))

        pre_report = PreconditionReport(
            checks=(
                PreconditionCheck(
                    name="target_ready",
                    passed=target_ready,
                    detail="" if target_ready else "target_node_failed_to_reach_ready_handshake",
                ),
                PreconditionCheck(
                    name="stimulus_applied",
                    passed=((actions_sent > 0 or wire_sent > 0) and len(peer_errors) == 0),
                    detail=(
                        f"peer_errors:{peer_errors[0]}"
                        if peer_errors
                        else ("" if (actions_sent > 0 or wire_sent > 0) else "external_stimulus_not_dispatched")
                    ),
                ),
            )
        )

        sub_matched = list(summary.get("sub_matched_events") or [])
        pub_matched = list(summary.get("pub_matched_events") or [])
        cur_sub_matched = list(summary.get("cur_sub_matched") if "cur_sub_matched" in summary else sub_matched)
        cur_pub_matched = list(summary.get("cur_pub_matched") if "cur_pub_matched" in summary else pub_matched)
        msg_lost = list(summary.get("message_lost_events") or [])
        rx_ts = list(summary.get("rx_source_timestamps") or [])

        # Inspect INFO_TS -> SampleInfo.source_timestamp arithmetic anomalies & drops
        corrupted_timestamps: list[dict[str, Any]] = []
        rx_ts_labels: set[str] = set()
        for item in rx_ts:
            label = str(item.get("data") or "")
            src_ns = item.get("source_timestamp")
            rx_ts_labels.add(label)
            if src_ns is None:
                continue
            src_val = int(src_ns)
            # TS_time_infinite_2038_ff = (0x7FFFFFFF, 0xFFFFFFFF): positive seconds (2147483647) overflowed to negative (-1)
            if label == "TS_time_infinite_2038_ff" and src_val < 0:
                corrupted_timestamps.append({"label": label, "source_timestamp": src_val, "defect": "positive_2038_overflow_to_negative"})
            # TS_uint32_fe_ff = (0xFFFFFFFE, 0xFFFFFFFF): signed (-2s) + unnormalized 0xFFFFFFFF ns produced +2.29s (1970 epoch)
            elif label == "TS_uint32_fe_ff" and (0 < src_val < 10_000_000_000):
                corrupted_timestamps.append({"label": label, "source_timestamp": src_val, "defect": "signed_sec_plus_raw_u32_frac_overflow"})

        steps_executed = list(receipt.get("steps_executed") or [])
        info_ts_valid_sample_dropped = False
        if "wire_edge_info_ts" in steps_executed and wire_sent >= 4 and len(rx_ts) > 0:
            # TS_zero was delivered on the same channel, proving wire path is live, yet TS_time_infinite_2038_ff was dropped
            if "TS_zero" in rx_ts_labels and "TS_time_infinite_2038_ff" not in rx_ts_labels:
                info_ts_valid_sample_dropped = True

        # Inspect message_lost integer wraparound
        msg_lost_overflow = False
        for entry in msg_lost:
            if len(entry) >= 2:
                tot, chg = int(entry[0]), int(entry[1])
                if tot < 0 or chg < 0 or tot >= (1 << 32) or chg >= (1 << 31):
                    msg_lost_overflow = True

        return {
            "rmw": str(raw.get("rmw") or ""),
            "operator_id": str(raw.get("operator_id") or ""),
            "operator_chain": str(raw.get("operator_chain") or raw.get("operator_id") or ""),
            "family": str(raw.get("family") or ""),
            "executor_mode": str(raw.get("executor_mode") or "single_threaded"),
            "preconditions_passed": pre_report.passed,
            "precondition_report": pre_report.to_dict(),
            "target_returncode": raw.get("target_returncode"),
            "target_signal": raw.get("target_signal"),
            "target_timed_out": bool(raw.get("target_timed_out")),
            "teardown_error": raw.get("teardown_error"),
            "target_stderr_tail": str(raw.get("target_stderr_tail") or ""),
            "entity_generation": int(summary.get("entity_generation", 0)),
            "lifecycle_active": bool(summary.get("lifecycle_active", True)),
            "transitions": int(summary.get("transitions", 0)),
            "rx_count": int(summary.get("rx_count", 0)),
            "rx_samples": list(summary.get("rx_samples") or []),
            "rx_source_timestamps": rx_ts,
            "corrupted_timestamps": corrupted_timestamps,
            "info_ts_valid_sample_dropped": info_ts_valid_sample_dropped,
            "sub_matched_events": sub_matched,
            "pub_matched_events": pub_matched,
            "sub_matched_final_current": cur_sub_matched[-1][2] if cur_sub_matched else 0,
            "pub_matched_final_current": cur_pub_matched[-1][2] if cur_pub_matched else 0,
            "incompat_qos_count": len(summary.get("incompat_qos_events") or []),
            "incompat_type_count": len(summary.get("incompat_type_events") or []),
            "deadline_event_count": len(summary.get("deadline_events") or []),
            "liveliness_event_count": len(summary.get("liveliness_events") or []),
            "message_lost_events": msg_lost,
            "message_lost_overflow": msg_lost_overflow,
            "unhandled_errors": list(summary.get("unhandled_errors") or []),
            "filter_calls": int(summary.get("filter_calls", 0)),
            "filter_errors": list(summary.get("filter_errors") or []),
            "steps_executed": steps_executed,
            "stimulus_actions_sent": actions_sent,
            "wire_packets_sent": wire_sent,
            "duplicate_goal_results": list(receipt.get("duplicate_goal_results") or []),
            "action_race_statuses": list(receipt.get("action_race_statuses") or []),
            "service_timeouts": int(receipt.get("service_timeouts", 0)),
            "post_health_op_ok": receipt.get("post_health_op_ok"),
            "post_health_action_ok": receipt.get("post_health_action_ok"),
            "rss_delta_kb": int(proc.get("rss_delta_kb", 0)),
            "vmsize_delta_kb": int(proc.get("vmsize_delta_kb", 0)),
            "fd_delta": int(proc.get("fd_delta", 0)),
            "raw_sha256": raw_bundle.get("raw_sha256", ""),
        }
