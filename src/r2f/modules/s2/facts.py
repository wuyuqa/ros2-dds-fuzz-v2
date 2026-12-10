"""Structured blackbox side-channel fact extraction and precondition gating for S2_QOS_POLICY_HISTORY_RESOURCE."""

from __future__ import annotations

from typing import Any, Mapping

from r2f.core.pipeline import PreconditionCheck, PreconditionReport


class S2FactProducer:
    """Extracts auditable RxO compatibility, IncompatibleQoS, retention window, CFT parameter & resource facts."""

    def produce(self, raw_bundle: Mapping[str, Any]) -> dict[str, Any]:
        raw = raw_bundle.get("raw") if "raw" in raw_bundle else raw_bundle
        summary = dict(raw.get("target_summary") or {})
        graph = dict(summary.get("graph_snapshot") or {})
        obs = dict(raw.get("qos_observations") or {})
        proc_pre = dict(raw.get("proc_pre") or {})
        proc_peak = dict(raw.get("proc_peak") or {})
        expectations = dict(raw.get("oracle_expectations") or {})
        mut_spec = dict(raw.get("mutation_spec") or {})
        qos_mode = str(raw.get("qos_mode") or mut_spec.get("qos_mode") or "standard_sedp_rxo_and_key_flood")

        target_ready = bool(raw.get("target_ready")) and bool(raw.get("seed_ready"))
        peer_errors = list(raw.get("peer_errors") or [])
        stim_ok = bool(raw.get("stimulus_applied")) and len(peer_errors) == 0

        stim_detail = ""
        if peer_errors:
            stim_detail = f"peer_errors:{peer_errors[0]}"
        elif not raw.get("stimulus_applied"):
            stim_detail = "qos_stimulus_not_applied"

        pre_report = PreconditionReport(
            checks=(
                PreconditionCheck(
                    name="target_and_baseline_ready",
                    passed=target_ready,
                    detail="" if target_ready else "target_or_seed_handshake_failed",
                ),
                PreconditionCheck(
                    name="stimulus_applied",
                    passed=stim_ok,
                    detail=stim_detail,
                ),
            )
        )

        base_rx = [str(x) for x in (summary.get("base_rx") or [])]
        test_rx = [str(x) for x in (summary.get("test_rx") or [])]
        health_rx_count = sum(1 for x in base_rx if x.startswith("HEALTH_"))

        sub_iqos = list(summary.get("sub_incompat_qos") or [])
        pub_iqos = list(summary.get("pub_incompat_qos") or [])

        cft_results = list(obs.get("cft_param_results") or [])
        cft_over_100_accepted = [
            r for r in cft_results if bool(r.get("expect_reject")) and bool(r.get("create_accepted"))
        ]
        cft_valid_100_rejected = [
            r for r in cft_results if (not bool(r.get("expect_reject"))) and (not bool(r.get("create_accepted")))
        ]
        cft_dyn = dict(obs.get("cft_dynamic_105") or {})
        if cft_dyn.get("set_105_accepted"):
            cft_over_100_accepted.append({"param_count": 105, "dynamic_set": True})

        rss_delta_kb = max(0, int(proc_peak.get("VmRSS", 0)) - int(proc_pre.get("VmRSS", 0)))
        vmsize_delta_kb = max(0, int(proc_peak.get("VmSize", 0)) - int(proc_pre.get("VmSize", 0)))
        fd_delta = max(0, int(proc_peak.get("fd_count", 0)) - int(proc_pre.get("fd_count", 0)))

        return {
            "rmw": str(raw.get("rmw") or ""),
            "peer_rmw": str(raw.get("peer_rmw") or raw.get("rmw") or ""),
            "operator_id": str(raw.get("operator_id") or ""),
            "operator_chain": str(raw.get("operator_chain") or raw.get("operator_id") or ""),
            "family": str(raw.get("family") or ""),
            "qos_mode": qos_mode,
            "preconditions_passed": pre_report.passed,
            "precondition_report": pre_report.to_dict(),
            "oracle_expectations": expectations,
            "target_returncode": raw.get("target_rc"),
            "target_signal": raw.get("target_signal"),
            "target_timed_out": bool(raw.get("target_timed_out")) or bool(raw.get("outer_timed_out")),
            "target_stderr_tail": str(raw.get("target_stderr") or "")[-800:],
            "unhandled_errors": list(summary.get("unhandled_errors") or []),
            "graph_errors": list(graph.get("graph_errors") or []),
            "wire_packet_count": int(raw.get("wire_packet_count", 0)),
            "health_rx_count": health_rx_count,
            "test_rx": test_rx,
            "test_rx_count": int(summary.get("test_rx_count", len(test_rx))),
            "sub_incompat_qos": sub_iqos,
            "pub_incompat_qos": pub_iqos,
            "sub_incompat_qos_count": len(sub_iqos),
            "pub_incompat_qos_count": len(pub_iqos),
            "rxo_reader_out_samples": int(obs.get("rxo_reader_out_samples", 0)),
            "xml_submode": str(obs.get("xml_submode") or ""),
            "inconsistent_qos_rejected_cleanly": bool(obs.get("inconsistent_qos_rejected_cleanly", False)),
            "declared_tl_depth": int(obs.get("declared_tl_depth", 0)),
            "actual_tl_retained_count": int(obs.get("actual_tl_retained_count", 0)),
            "xml_exclusive_active_on_rmw": bool(obs.get("xml_exclusive_active_on_rmw", False)),
            "low_strength_delivered_while_high_live": bool(obs.get("low_strength_delivered_while_high_live", False)),
            "high_strength_delivered": bool(obs.get("high_strength_delivered", False)),
            "history_submode": str(obs.get("submode") or ""),
            "declared_depth": int(obs.get("declared_depth", 0)),
            "published_total": int(obs.get("published_total", 0)),
            "expected_tail": list(obs.get("expected_tail") or []),
            "actual_tl_rx": list(obs.get("actual_tl_rx") or []),
            "exact_tail_matched": bool(obs.get("exact_tail_matched", True)),
            "received_count": int(obs.get("received_count", 0)),
            "cft_over_100_accepted": cft_over_100_accepted,
            "cft_valid_100_rejected": cft_valid_100_rejected,
            "rss_delta_kb": rss_delta_kb,
            "vmsize_delta_kb": vmsize_delta_kb,
            "fd_delta": fd_delta,
        }
