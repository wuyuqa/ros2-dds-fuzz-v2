"""Structured blackbox side-channel fact extraction and precondition gating for S4_TYPE_SCHEMA_XTYPES."""

from __future__ import annotations

import re
from typing import Any, Mapping

from r2f.core.pipeline import PreconditionCheck, PreconditionReport

_VALID_RIHS01_RE = re.compile(r"^RIHS01_[0-9a-fA-F]{64}$")


class S4FactProducer:
    """Extracts auditable XTypes matching, RIHS01 projection, GetTypeDescription & resource facts."""

    def produce(self, raw_bundle: Mapping[str, Any]) -> dict[str, Any]:
        raw = raw_bundle.get("raw") if "raw" in raw_bundle else raw_bundle
        summary = dict(raw.get("target_summary") or {})
        graph = dict(summary.get("graph_snapshot") or {})
        proc_pre = dict(raw.get("proc_pre") or {})
        proc_peak = dict(raw.get("proc_peak") or {})
        expectations = dict(raw.get("oracle_expectations") or {})
        mut_spec = dict(raw.get("mutation_spec") or {})

        target_ready = bool(raw.get("target_ready")) and bool(raw.get("seed_ready"))
        peer_errors = list(raw.get("peer_errors") or [])
        wire_steps_cfg = list(mut_spec.get("wire_steps") or [])
        peer_cfg = dict(mut_spec.get("peer_config") or {})

        wire_count = int(raw.get("wire_packet_count", 0))
        gtd_results = list(raw.get("gtd_results") or [])
        templates_ok = (not wire_steps_cfg) or (bool(raw.get("templates_captured")) and wire_count > 0)
        gtd_dispatched = (not peer_cfg.get("gtd_requests")) or (len(gtd_results) > 0)
        peer_stim_ok = templates_ok and gtd_dispatched and len(peer_errors) == 0

        stim_detail = ""
        if peer_errors:
            stim_detail = f"peer_errors:{peer_errors[0]}"
        elif not templates_ok:
            stim_detail = "wire_templates_or_packets_missing"
        elif not gtd_dispatched:
            stim_detail = "gtd_service_requests_not_dispatched"

        pre_report = PreconditionReport(
            checks=(
                PreconditionCheck(
                    name="target_ready",
                    passed=target_ready,
                    detail="" if target_ready else "target_or_seed_handshake_failed",
                ),
                PreconditionCheck(
                    name="stimulus_applied",
                    passed=peer_stim_ok,
                    detail=stim_detail,
                ),
            )
        )

        base_rx = list(summary.get("base_rx") or [])
        health_rx_count = sum(1 for x in base_rx if str(x).startswith("HEALTH_"))
        test_rx = list(summary.get("test_rx") or [])
        test_sub_matched = [
            ev for ev in (summary.get("test_sub_matched") or []) if len(ev) >= 2 and ev[0] == "test_sub"
        ]
        out_pub_matched = [
            ev for ev in (summary.get("out_pub_matched") or []) if len(ev) >= 3 and ev[0] == "out_pub"
        ]
        # Baseline peer already subscribes to out_topic (total_count=1); synthetic reader match bumps total_count >= 2
        synth_out_pub_matched = any(int(ev[1]) >= 2 for ev in out_pub_matched)
        test_sub_matched_total = max((int(ev[1]) for ev in test_sub_matched), default=0)

        incompat_qos = list(summary.get("incompat_qos") or [])
        incompat_type = list(summary.get("incompat_type") or [])
        test_incompat_qos = [e for e in incompat_qos if e and e[0] == "test_sub"]
        out_incompat_qos = [e for e in incompat_qos if e and e[0] == "out_pub"]

        endpoints = list(graph.get("endpoints") or [])
        test_topic = str(raw.get("test_topic") or "")
        malformed_graph_type_hashes: list[dict[str, Any]] = []
        test_pub_hashes: list[str] = []
        for ep in endpoints:
            th = str(ep.get("type_hash") or "")
            if ep.get("topic") == test_topic and ep.get("role") == "pub":
                test_pub_hashes.append(th)
            if th and th not in ("TypeHashNotSupported", "INVALID") and not _VALID_RIHS01_RE.match(th):
                malformed_graph_type_hashes.append({
                    "topic": ep.get("topic"),
                    "role": ep.get("role"),
                    "type": ep.get("type"),
                    "type_hash": th[:120],
                })

        gtd_unexpected_successes: list[dict[str, Any]] = []
        gtd_name_mismatch_accepted: list[dict[str, Any]] = []
        gtd_valid_failures: list[dict[str, Any]] = []
        gtd_timeouts: list[str] = []
        for item in gtd_results:
            if item.get("timed_out"):
                gtd_timeouts.append(str(item.get("tag", "gtd")))
                continue
            exp_rej = bool(item.get("expect_reject", False))
            succ = bool(item.get("successful", False))
            req_name = str(item.get("requested_type_name") or "")
            ret_name = str(item.get("returned_type_name") or "")
            if exp_rej and succ:
                gtd_unexpected_successes.append(item)
                if req_name and ret_name and req_name != ret_name:
                    gtd_name_mismatch_accepted.append(item)
            elif (not exp_rej) and (not succ):
                gtd_valid_failures.append(item)

        stderr_full = str(raw.get("target_stderr") or "")
        gtd_rcutils_error_overwrite = (
            "This error state is being overwritten" in stderr_full and "type_hash.c:" in stderr_full
        )
        cross_rmw_serdata_deser_swallowed = (
            "serdata.cpp:" in stderr_full and "Failed to parse type hash ''" in stderr_full
        )

        rss_delta_kb = max(0, int(proc_peak.get("VmRSS", 0)) - int(proc_pre.get("VmRSS", 0)))
        vmsize_delta_kb = max(0, int(proc_peak.get("VmSize", 0)) - int(proc_pre.get("VmSize", 0)))
        fd_delta = max(0, int(proc_peak.get("fd_count", 0)) - int(proc_pre.get("fd_count", 0)))

        return {
            "rmw": str(raw.get("rmw") or ""),
            "peer_rmw": str(raw.get("peer_rmw") or raw.get("rmw") or ""),
            "operator_id": str(raw.get("operator_id") or ""),
            "operator_chain": str(raw.get("operator_chain") or raw.get("operator_id") or ""),
            "family": str(raw.get("family") or ""),
            "preconditions_passed": pre_report.passed,
            "precondition_report": pre_report.to_dict(),
            "oracle_expectations": expectations,
            "target_returncode": raw.get("target_rc"),
            "target_signal": raw.get("target_signal"),
            "target_timed_out": bool(raw.get("target_timed_out")) or bool(raw.get("outer_timed_out")),
            "target_stderr_tail": str(raw.get("target_stderr") or "")[-800:],
            "unhandled_errors": list(summary.get("unhandled_errors") or []),
            "graph_errors": list(graph.get("graph_errors") or []),
            "wire_packet_count": wire_count,
            "health_rx_count": health_rx_count,
            "gtd_health_ok": bool(raw.get("gtd_health_ok", True)),
            "test_rx": test_rx,
            "complex_rx": int(summary.get("complex_rx", 0)),
            "desc_rx": list(summary.get("desc_rx") or []),
            "churn_cycles": int(summary.get("churn_cycles", 0)),
            "test_sub_matched_total": test_sub_matched_total,
            "synth_out_pub_matched": synth_out_pub_matched,
            "incompat_qos_count": len(incompat_qos),
            "test_incompat_qos_count": len(test_incompat_qos),
            "out_incompat_qos_count": len(out_incompat_qos),
            "incompat_type_count": len(incompat_type),
            "discovered_hashes": dict(raw.get("discovered_hashes") or {}),
            "test_pub_hashes": test_pub_hashes,
            "malformed_graph_type_hashes": malformed_graph_type_hashes,
            "gtd_results_count": len(gtd_results),
            "gtd_unexpected_successes": gtd_unexpected_successes,
            "gtd_name_mismatch_accepted": gtd_name_mismatch_accepted,
            "gtd_valid_failures": gtd_valid_failures,
            "gtd_timeouts": gtd_timeouts,
            "gtd_rcutils_error_overwrite": gtd_rcutils_error_overwrite,
            "cross_rmw_serdata_deser_swallowed": cross_rmw_serdata_deser_swallowed,
            "rss_delta_kb": rss_delta_kb,
            "vmsize_delta_kb": vmsize_delta_kb,
            "fd_delta": fd_delta,
            "raw_sha256": raw_bundle.get("raw_sha256", ""),
        }
