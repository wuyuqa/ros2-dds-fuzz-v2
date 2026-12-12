"""Objective 7-rule blackbox oracle and root-cause candidate key derivation for S6_TRANSPORT_LOCATOR_REACHABILITY."""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from r2f.core.pipeline import CandidateKey, make_candidate_key

RULE_TRANSPORT_CRASH = "transport.endpoint_signal_crash"
RULE_TRANSPORT_RECONNECT_WEDGE = "transport.reconnection_failure_or_permanent_wedge"
RULE_TRANSPORT_REFLECTION_STORM = "transport.self_reflection_packet_storm"
RULE_TRANSPORT_FALLBACK_MIGRATION = "transport.locator_fallback_or_port_migration_broken"
RULE_TRANSPORT_ISOLATION_DEDUP = "transport.isolation_breach_or_multihome_dup_delivery"
RULE_TRANSPORT_RESOURCE_LEAK = "transport.shm_or_socket_resource_leak"
RULE_TRANSPORT_CROSS_RMW_DIFF = "transport.cross_rmw_differential"


class S6Oracle:
    """Evaluates S6 transport/locator/SHM/reconnection/isolation facts after precondition gating."""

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
        t_mode = str(facts.get("transport_mode") or "standard_wire_and_shm")

        # 1. Fatal signal crash (SIGSEGV / SIGABRT / SIGBUS / SIGILL / SIGFPE)
        if (not target_to) and (target_sig is not None or (isinstance(target_rc, int) and target_rc < 0)):
            sig_label = target_sig or f"rc_{target_rc}"
            return {
                "verdict": "anomaly",
                "rule_id": RULE_TRANSPORT_CRASH,
                "severity": "critical",
                "candidate_eligible": True,
                "failure_bucket": f"transport_signal_crash:{sig_label}",
                "reason": f"Target ROS 2 node terminated with {sig_label} under S6 transport/locator stimulus.",
            }

        # 2. Target hang / process deadlock timeout
        if target_to:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_TRANSPORT_RECONNECT_WEDGE,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "transport_target_hang_timeout",
                "reason": "Target ROS 2 node hung and timed out under S6 transport stimulus.",
            }

        # 3. Resource leak / memory spike / unhandled runtime exception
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
                "rule_id": RULE_TRANSPORT_RESOURCE_LEAK,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": f"transport_resource_or_runtime_error:{why[:56]}",
                "reason": (
                    f"Transport resource spike or runtime exception "
                    f"(rss_delta_kb={rss_kb}, vmsize_delta_kb={vmsz_kb}, fd_delta={fd_delta}, "
                    f"errors={unhandled or graph_errors})."
                ),
            }

        # 4. Self-referential locator packet reflection amplification storm
        if expectations.get("check_reflection_storm"):
            dgram_delta = int(facts.get("udp_out_datagrams_window_delta", 0))
            if dgram_delta >= 400:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_REFLECTION_STORM,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "self_referential_locator_amplification_storm",
                    "reason": (
                        f"Self-referential locator induced UDP reflection packet storm "
                        f"({dgram_delta} outbound UDP datagrams in 0.45s window)."
                    ),
                }

        # 5. Discovery Server mode: multicast SPDP leak / silent ignore vs server-restart reconnection wedge
        if t_mode == "discovery_server_reconnect":
            spdp_leaked = int(facts.get("spdp_multicast_leaked_under_ds", 0))
            ds_pre = int(facts.get("ds_pre_rx", 0))
            ds_post = int(facts.get("ds_post_rx", 0))
            if spdp_leaked > 0 and ds_pre == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_ISOLATION_DEDUP,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "ros_discovery_server_env_ignored_multicast_spdp_leak",
                    "reason": (
                        f"RMW ({facts.get('rmw')}) silently ignored public ROS_DISCOVERY_SERVER configuration "
                        f"(ds_pre_rx=0, ds_post_rx={ds_post}) and leaked {spdp_leaked} multicast SPDP packets."
                    ),
                }
            if bool(facts.get("ds_kill_and_restart")) and ds_pre > 0 and ds_post == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_RECONNECT_WEDGE,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "discovery_server_restart_client_reconnection_wedge",
                    "reason": (
                        f"ROS_DISCOVERY_SERVER client received {ds_pre} pre-crash samples but 0 post-restart "
                        "samples after Discovery Server crashed and restarted on identical ID/address/port."
                    ),
                }
            if ds_post == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_RECONNECT_WEDGE,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "discovery_server_post_stimulus_unresponsive",
                    "reason": f"Discovery Server client lost delivery after stimulus (ds_pre={ds_pre}, ds_post=0).",
                }
            return {
                "verdict": "pass",
                "rule_id": None,
                "severity": "none",
                "candidate_eligible": False,
                "failure_bucket": "none",
                "reason": "ROS_DISCOVERY_SERVER transport connectivity and recovery held.",
            }

        # 6. Virtual NIC (veth0/veth1) link-flap reconnection check
        if t_mode == "veth_link_flap":
            pre_f = int(facts.get("pre_flap_rx", 0))
            post_f = int(facts.get("post_flap_rx", 0))
            if pre_f > 0 and post_f == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_RECONNECT_WEDGE,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "veth_nic_link_flap_reconnection_failure",
                    "reason": f"Target failed to resume delivery after veth0 down/up link flap (pre={pre_f}, post=0).",
                }
            return {
                "verdict": "pass",
                "rule_id": None,
                "severity": "none",
                "candidate_eligible": False,
                "failure_bucket": "none",
                "reason": f"Target automatically reconnected across veth0 link flap (pre={pre_f}, post={post_f}).",
            }

        # 7. Post-stimulus baseline health check for standard_wire_and_shm & localhost_range_isolation
        if int(facts.get("health_rx_count", 0)) == 0:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_TRANSPORT_RECONNECT_WEDGE,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "post_stimulus_transport_health_probe_dropped",
                "reason": "Target node ceased receiving post-stimulus baseline health probes (health_rx_count=0).",
            }

        # 8. Two-netns ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST non-loopback LAN isolation check
        if t_mode == "localhost_range_isolation" or expectations.get("expect_localhost_range_isolated"):
            rem_rx = list(facts.get("remote_netns_lan_injected_rx") or [])
            rem_pubs = int(facts.get("remote_netns_lan_discovered_pubs", 0))
            if rem_rx or rem_pubs > 0:
                bucket = (
                    "localhost_discovery_range_accepts_remote_lan_discovery_and_data"
                    if rem_rx
                    else "localhost_discovery_range_accepts_remote_lan_discovery"
                )
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_ISOLATION_DEDUP,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": bucket,
                    "reason": (
                        f"Node configured with ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST accepted remote "
                        f"non-loopback veth netns (10.200.0.2 -> 10.200.0.1) traffic "
                        f"(discovered_pubs={rem_pubs}, injected_rx={rem_rx})."
                    ),
                }

        # 9. Cross-domain isolation & multi-home redundant locator single-SN deduplication
        if int(facts.get("cross_domain_leaked_count", 0)) > 0:
            return {
                "verdict": "anomaly",
                "rule_id": RULE_TRANSPORT_ISOLATION_DEDUP,
                "severity": "high",
                "candidate_eligible": True,
                "failure_bucket": "cross_domain_id_port_isolation_breach",
                "reason": f"Target accepted {facts.get('cross_domain_leaked_count')} samples from adjacent ROS_DOMAIN_ID.",
            }

        if expectations.get("expect_multihome_dedup"):
            rel_d = int(facts.get("rel_dup_sn1_count", 0))
            be_d = int(facts.get("be_dup_sn1_count", 0))
            if rel_d > 1 or be_d > 1:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_ISOLATION_DEDUP,
                    "severity": "medium",
                    "candidate_eligible": True,
                    "failure_bucket": "multihome_multi_locator_duplicate_sample_delivery",
                    "reason": (
                        f"Identical RTPS SequenceNumber=1 sent across multi-home locators was delivered "
                        f"multiple times (rel_dup={rel_d}, be_dup={be_d})."
                    ),
                }

        # 10. Multi-locator fallback (unreachable UDP blackhole / unreachable SHM -> valid UDP) & port migration
        if expectations.get("expect_shm_to_udp_fallback"):
            if int(facts.get("shm_fallback_port_a_rtps", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_FALLBACK_MIGRATION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "unreachable_shm_locator_strips_valid_udp_fallback",
                    "reason": (
                        "Endpoint advertising unreachable same-host LOCATOR_KIND_SHM (kind=16) alongside a valid "
                        "reachable LOCATOR_KIND_UDPv4 (127.0.0.1) received 0 UDP packets (valid UDP fallback discarded)."
                    ),
                }

        if expectations.get("expect_blackhole_udp_fallback"):
            if int(facts.get("fallback_port_a_rtps", 0)) == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_FALLBACK_MIGRATION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "multi_locator_unreachable_unicast_blocks_valid_fallback",
                    "reason": (
                        "Multi-locator endpoint with unreachable unicast locator preceding valid reachable "
                        "127.0.0.1 UDP locator received 0 packets on valid fallback locator."
                    ),
                }

        if expectations.get("expect_port_migration"):
            pre_m = int(facts.get("pre_mig_port_a_rtps", 0))
            post_m = int(facts.get("post_mig_port_b_rtps", 0))
            if pre_m > 0 and post_m == 0:
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_FALLBACK_MIGRATION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "runtime_sedp_unicast_locator_port_migration_ignored",
                    "reason": (
                        f"Target delivered {pre_m} RTPS packets on initial port_a but 0 packets on migrated "
                        "port_b after live SEDP PID_UNICAST_LOCATOR update."
                    ),
                }

        if expectations.get("expect_cft_mixed_shm_udp"):
            cft_native = bool(facts.get("cft_native_active", False))
            if (
                (cft_native and int(facts.get("cft_blocked_leaked", 0)) > 0)
                or int(facts.get("cft_allow_shm_count", 0)) == 0
                or int(facts.get("cft_allow_udp_count", 0)) == 0
            ):
                return {
                    "verdict": "anomaly",
                    "rule_id": RULE_TRANSPORT_FALLBACK_MIGRATION,
                    "severity": "high",
                    "candidate_eligible": True,
                    "failure_bucket": "cft_mixed_shm_udp_transport_path_failure",
                    "reason": (
                        f"Mixed SHM+UDP ContentFilteredTopic delivery failed "
                        f"(allow_shm={facts.get('cft_allow_shm_count')}, "
                        f"allow_udp={facts.get('cft_allow_udp_count')}, "
                        f"blocked_leaked={facts.get('cft_blocked_leaked')})."
                    ),
                }

        return {
            "verdict": "pass",
            "rule_id": None,
            "severity": "none",
            "candidate_eligible": False,
            "failure_bucket": "none",
            "reason": "All S6 transport, locator selection, SHM/UDP reachability, reconnection, and isolation invariants held.",
        }


def derive_s6_candidate_key(facts: Mapping[str, Any], verdict: Mapping[str, Any]) -> CandidateKey:
    return make_candidate_key(
        module_id="s6",
        rmw=str(facts.get("rmw") or "unknown"),
        rule_id=str(verdict.get("rule_id") or "none"),
        failure_bucket=str(verdict.get("failure_bucket") or "unknown"),
        operator_chain=str(facts.get("operator_chain") or facts.get("operator_id") or "unknown"),
        msg_type=str(facts.get("transport_mode") or "standard_wire_and_shm"),
        delivery_signature=f"h={facts.get('health_rx_count', 0)}:w={facts.get('wire_packet_count', 0)}",
    )


def evaluate_s6_cross_rmw_differential(executed_results: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Identify Depth-1 S6 operators where Fast DDS and Cyclone DDS diverge on verdict or rule_id."""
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
                "reason": f"Cross-RMW S6 transport/locator differential on {op_id}: {outcomes}",
            })
    return diffs
