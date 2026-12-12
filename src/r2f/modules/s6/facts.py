"""Structured blackbox side-channel fact extraction and precondition gating for S6_TRANSPORT_LOCATOR_REACHABILITY."""

from __future__ import annotations

from typing import Any, Mapping

from r2f.core.pipeline import PreconditionCheck, PreconditionReport


class S6FactProducer:
    """Extracts auditable transport reachability, fallback, migration, reconnection & isolation facts."""

    def produce(self, raw_bundle: Mapping[str, Any]) -> dict[str, Any]:
        raw = raw_bundle.get("raw") if "raw" in raw_bundle else raw_bundle
        summary = dict(raw.get("target_summary") or {})
        graph = dict(summary.get("graph_snapshot") or {})
        obs = dict(raw.get("transport_observations") or {})
        shm_snap = dict(raw.get("shm_snapshot") or {})
        proc_pre = dict(raw.get("proc_pre") or {})
        proc_peak = dict(raw.get("proc_peak") or {})
        expectations = dict(raw.get("oracle_expectations") or {})
        mut_spec = dict(raw.get("mutation_spec") or {})
        transport_mode = str(raw.get("transport_mode") or mut_spec.get("transport_mode") or "standard_wire_and_shm")

        target_ready = bool(raw.get("target_ready")) and bool(raw.get("seed_ready"))
        peer_errors = list(raw.get("peer_errors") or [])
        stim_ok = bool(raw.get("stimulus_applied")) and len(peer_errors) == 0

        stim_detail = ""
        if peer_errors:
            stim_detail = f"peer_errors:{peer_errors[0]}"
        elif not raw.get("stimulus_applied"):
            stim_detail = "transport_stimulus_not_applied"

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
        rel_rx = [str(x) for x in (summary.get("rel_rx") or [])]
        be_rx = [str(x) for x in (summary.get("be_rx") or [])]
        cft_rx = [str(x) for x in (summary.get("cft_rx") or [])]

        health_rx_count = sum(1 for x in base_rx if x.startswith("HEALTH_"))
        cross_domain_leaked_count = sum(1 for x in (base_rx + rel_rx) if x.startswith("XDOM_LEAK_"))
        rel_dup_sn1_count = sum(1 for x in rel_rx if x == "MH_DUP_SN1")
        be_dup_sn1_count = sum(1 for x in be_rx if x == "MH_DUP_SN1")

        cft_allow_shm_count = sum(1 for x in cft_rx if x.startswith(("PASS_SHM_", "ALLOW_SHM_")))
        cft_allow_udp_count = sum(1 for x in cft_rx if x.startswith(("PASS_UDP_", "ALLOW_UDP_")))
        cft_blocked_leaked = sum(1 for x in cft_rx if x.startswith("BLOCK_"))

        rss_delta_kb = max(0, int(proc_peak.get("VmRSS", 0)) - int(proc_pre.get("VmRSS", 0)))
        vmsize_delta_kb = max(0, int(proc_peak.get("VmSize", 0)) - int(proc_pre.get("VmSize", 0)))
        fd_delta = max(0, int(proc_peak.get("fd_count", 0)) - int(proc_pre.get("fd_count", 0)))
        shm_post_files = [str(f) for f in (shm_snap.get("post") or []) if str(f).startswith("fastrtps")]

        return {
            "rmw": str(raw.get("rmw") or ""),
            "operator_id": str(raw.get("operator_id") or ""),
            "operator_chain": str(raw.get("operator_chain") or raw.get("operator_id") or ""),
            "family": str(raw.get("family") or ""),
            "transport_mode": transport_mode,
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
            "out_published": int(summary.get("out_published", 0)),
            "rel_rx": rel_rx,
            "be_rx": be_rx,
            "cft_rx": cft_rx,
            "cft_native_active": bool(summary.get("cft_native_active", False)),
            "cft_allow_shm_count": cft_allow_shm_count,
            "cft_allow_udp_count": cft_allow_udp_count,
            "cft_blocked_leaked": cft_blocked_leaked,
            "cross_domain_leaked_count": cross_domain_leaked_count,
            "rel_dup_sn1_count": rel_dup_sn1_count,
            "be_dup_sn1_count": be_dup_sn1_count,
            "fallback_port_a_rtps": int(obs.get("fallback_probe_port_a_rtps", 0)),
            "fallback_port_a_user": int(obs.get("fallback_probe_port_a_user", 0)),
            "shm_fallback_port_a_rtps": int(obs.get("shm_fallback_port_a_rtps", 0)),
            "shm_fallback_port_a_user": int(obs.get("shm_fallback_port_a_user", 0)),
            "pre_mig_port_a_rtps": int(obs.get("pre_mig_port_a_rtps", 0)),
            "post_mig_port_b_rtps": int(obs.get("post_mig_port_b_rtps", 0)),
            "udp_out_datagrams_window_delta": int(obs.get("udp_out_datagrams_window_delta", 0)),
            "info_reply_redirected_rtps": int(obs.get("info_reply_redirected_rtps", 0)),
            "ds_kill_and_restart": bool(obs.get("ds_kill_and_restart", False)),
            "ds_pre_rx": int(obs.get("ds_pre_rx", 0)),
            "ds_post_rx": int(obs.get("ds_post_rx", 0)),
            "spdp_multicast_leaked_under_ds": int(obs.get("spdp_multicast_leaked_under_ds", 0)),
            "veth_link_flapped": bool(obs.get("veth_link_flapped", False)),
            "pre_flap_rx": int(obs.get("pre_flap_rx", 0)),
            "post_flap_rx": int(obs.get("post_flap_rx", 0)),
            "localhost_range_active": bool(obs.get("localhost_range_active", False)),
            "remote_netns_lan_discovered_pubs": int(obs.get("remote_netns_lan_discovered_pubs", 0)),
            "remote_netns_lan_injected_rx": list(obs.get("remote_netns_lan_injected_rx") or []),
            "shm_post_segment_count": len(shm_post_files),
            "rss_delta_kb": rss_delta_kb,
            "vmsize_delta_kb": vmsize_delta_kb,
            "fd_delta": fd_delta,
        }
