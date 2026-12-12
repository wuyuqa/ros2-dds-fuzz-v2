"""Semantic targets for S6_TRANSPORT_LOCATOR_REACHABILITY."""

from __future__ import annotations

from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep

TRANSPORT_LOCATOR_SHM_TARGET = "transport.locator_and_shm_reachability.fuzz_v1"
TRANSPORT_RECONNECT_ISOLATION_TARGET = "transport.reconnection_and_network_isolation.fuzz_v1"

S6_EXECUTION_ORDER = (
    TRANSPORT_LOCATOR_SHM_TARGET,
    TRANSPORT_RECONNECT_ISOLATION_TARGET,
)
S6_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]

S6_RULE_CONTRACT = {
    "transport.endpoint_signal_crash": (
        "Target ROS 2 node terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGFPE) "
        "under external RTPS locator, SHM/DataSharing metadata, Discovery Server, or INFO_REPLY stimuli."
    ),
    "transport.reconnection_failure_or_permanent_wedge": (
        "Target node hung, dropped post-stimulus health probes, failed to recover across virtual NIC "
        "(veth) link-down/up disruption, wedged after SHM peer SIGKILL, or failed to re-register after "
        "ROS_DISCOVERY_SERVER crash and restart."
    ),
    "transport.self_reflection_packet_storm": (
        "Target node entered a self-directed UDP RTPS packet amplification loop when remote SPDP/SEDP "
        "locators referenced the target's own metatraffic or user unicast ports."
    ),
    "transport.locator_fallback_or_port_migration_broken": (
        "Multi-locator endpoint announcement failed to fall back past a preceding unreachable UDP blackhole, "
        "closed port, or unreachable SHM locator to a valid reachable UDP locator, failed runtime SEDP "
        "unicast port migration, or broke mixed SHM+UDP ContentFilteredTopic delivery."
    ),
    "transport.isolation_breach_or_multihome_dup_delivery": (
        "Target violated ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST by accepting remote non-loopback LAN "
        "discovery/data over veth, leaked multicast SPDP / ignored ROS_DISCOVERY_SERVER, accepted cross-domain "
        "traffic, or delivered duplicate callbacks for a single SequenceNumber across redundant locators."
    ),
    "transport.shm_or_socket_resource_leak": (
        "Target exhibited excessive physical/virtual memory spike (VmRSS >= 64 MiB or VmSize >= 1.5 GiB), "
        "socket/FD leak (FD delta >= 48), or unhandled runtime/graph error under transport churn."
    ),
    "transport.cross_rmw_differential": (
        "Divergent locator selection, multi-locator fallback, SHM/UDP priority, LOCALHOST range enforcement, "
        "or ROS_DISCOVERY_SERVER reconnection behavior across Fast DDS vs Cyclone DDS."
    ),
}


def s6_targets() -> dict[str, SemanticTarget]:
    """Return canonical SemanticTarget definitions for S6 external blackbox fuzzing."""
    loc_shm = SemanticTarget(
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        intent_and_scope=(
            "External blackbox RTPS unicast/multicast locator selection & bounds, self-referential port "
            "reflection guard, multi-locator blackhole/SHM fallback to valid UDP, out-of-the-box SHM peer "
            "abrupt SIGKILL stale-segment recovery, mixed SHM+UDP ContentFilteredTopic path selection, "
            "runtime SEDP PID_UNICAST_LOCATOR port migration, RTPS INFO_SRC/INFO_REPLY context submessages, "
            "and multi-home single-SN deduplication (DDS_three S6.B1, S6.B2, S6.B5)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s6.locator_and_shm_transport_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_default_transport_target", action="start_ros2_node_in_isolated_netns_and_private_shm"),
            StateStep(step_id="apply_locator_or_shm_stimulus", action="dispatch_external_wire_locator_shm_or_port_migration"),
            StateStep(step_id="verify_reachability_and_dedup", action="verify_fallback_migration_dedup_and_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_transport_locator_and_shm",
                carrier="transport_locator_loopback",
                parameters={"families": ["S6.B1", "S6.B2", "S6.B5"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s6-transport-raw/v1",
            "signals": [
                "target_rc",
                "target_summary",
                "transport_observations",
                "shm_snapshot",
                "wire_receipts",
                "proc_peak",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["conformant_locator_fallback_and_clean_shm_udp_delivery"],
            "anomaly_rules": list(S6_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S6_RULE_CONTRACT),
        evidence_policy={
            "persist_wire_receipts_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S6_SUPPORTED_RMWS),
        control_contract={"isolated_netns_and_private_shm": True, "post_stimulus_health_probe": True},
    )

    recon_iso = SemanticTarget(
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        intent_and_scope=(
            "External blackbox ROS_DISCOVERY_SERVER crash/restart client reconnection & malformed server "
            "prefix/locator resilience, virtual NIC (veth0/veth1) link-down/up automatic reconnection, "
            "wildcard 0.0.0.0/:: & IPv6 dual-stack addressing, ICMP port-unreachable & max-MTU 65KB UDP "
            "datagram boundaries, two-namespace ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST isolation, "
            "multi-homed interface selection, and cross-ROS_DOMAIN_ID port isolation (DDS_three S6.B3, S6.B4)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s6.reconnection_and_isolation_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_isolated_netns_topology", action="provision_two_netns_veth_or_discovery_server"),
            StateStep(step_id="apply_link_flap_ds_restart_or_lan_probe", action="execute_nic_flap_ds_restart_or_cross_netns_probe"),
            StateStep(step_id="verify_reconnection_and_isolation", action="verify_post_event_recovery_and_range_isolation"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_transport_reconnection_and_isolation",
                carrier="transport_locator_loopback",
                parameters={"families": ["S6.B3", "S6.B4"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s6-transport-raw/v1",
            "signals": [
                "target_rc",
                "target_summary",
                "transport_observations",
                "wire_receipts",
                "proc_peak",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["automatic_transport_reconnection_and_strict_range_isolation"],
            "anomaly_rules": list(S6_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S6_RULE_CONTRACT),
        evidence_policy={
            "persist_wire_receipts_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S6_SUPPORTED_RMWS),
        control_contract={"isolated_netns_and_private_shm": True, "post_stimulus_health_probe": True},
    )

    return {
        TRANSPORT_LOCATOR_SHM_TARGET: loc_shm,
        TRANSPORT_RECONNECT_ISOLATION_TARGET: recon_iso,
    }
