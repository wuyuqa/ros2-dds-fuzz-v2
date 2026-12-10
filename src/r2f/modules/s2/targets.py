"""Semantic targets for S2_QOS_POLICY_HISTORY_RESOURCE."""

from __future__ import annotations

from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep

QOS_COMPATIBILITY_OWNERSHIP_TARGET = "qos.policy_compatibility_and_ownership.fuzz_v1"
QOS_HISTORY_RESOURCE_INSTANCE_TARGET = "qos.history_resource_and_instance_limits.fuzz_v1"

S2_EXECUTION_ORDER = (
    QOS_COMPATIBILITY_OWNERSHIP_TARGET,
    QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
)
S2_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]

S2_RULE_CONTRACT = {
    "qos.endpoint_signal_crash": (
        "Target ROS 2 node terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGFPE) "
        "under external SEDP QoS PIDs, XML History x ResourceLimits profiles, >100-param CFT, or PID_KEY_HASH floods."
    ),
    "qos.rxo_compatibility_or_partition_isolation_breach": (
        "Target violated OMG DDS v1.4 §2.2.3 RxO compatibility or Partition rules (e.g., matching incompatible "
        "EXCLUSIVE/SHARED Ownership, BY_SOURCE_TIMESTAMP DestinationOrder, or GROUP/coherent Presentation without "
        "IncompatibleQoS, or firing spurious IncompatibleQoS on non-matching Partition)."
    ),
    "qos.ownership_strength_arbitration_violation": (
        "EXCLUSIVE Ownership subscriber delivered samples from a lower-OwnershipStrength writer while a "
        "higher-strength live writer held exclusive ownership."
    ),
    "qos.inconsistent_history_resource_limits_accepted": (
        "Target silently accepted inconsistent OMG DDS §2.2.3.19 History x ResourceLimits configuration "
        "(e.g. history.depth > max_samples_per_instance / max_samples via public XML merge) and truncated "
        "declared retention, or accepted >100 ContentFilteredTopic expression parameters."
    ),
    "qos.history_retention_or_late_joiner_count_mismatch": (
        "KEEP_LAST(K) sliding window, TRANSIENT_LOCAL late-joiner history replay, or KEEP_ALL saturation "
        "drain delivered a sample set violating the declared depth/retention contract, or wedged responsiveness."
    ),
    "qos.instance_or_resource_allocation_oom_leak": (
        "High-cardinality PID_KEY_HASH multi-instance flood, extreme PID_RESOURCE_LIMITS, or WITH_KEY/NO_KEY "
        "mismatch caused excessive memory growth (VmRSS >= 64 MiB or VmSize >= 1.5 GiB), FD leak (>= 48), "
        "or unhandled runtime error."
    ),
    "qos.cross_rmw_differential": (
        "Divergent RxO QoS compatibility enforcement, Partition status reporting, XML ResourceLimits consistency, "
        "or late-joiner history behavior across Fast DDS vs Cyclone DDS."
    ),
}


def s2_targets() -> dict[str, SemanticTarget]:
    """Return canonical SemanticTarget definitions for S2 external/public blackbox fuzzing."""
    rxo_own = SemanticTarget(
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        intent_and_scope=(
            "External blackbox SEDP RxO compatibility matrix (Ownership SHARED vs EXCLUSIVE, OwnershipStrength "
            "multi-writer arbitration, Partition exact/wildcard fnmatch isolation & status conformance, "
            "DestinationOrder BY_SOURCE_TIMESTAMP, Presentation GROUP/TOPIC coherent/ordered, LatencyBudget, "
            "Lifespan, TimeBasedFilter, and malformed QoS PID encodings) (DDS_three S2.B3)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s2.rxo_and_ownership_target_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_qos_observer_target", action="start_ros2_node_with_qos_event_callbacks"),
            StateStep(step_id="inject_sedp_rxo_or_ownership_writers", action="dispatch_external_sedp_qos_or_strength_arbitration"),
            StateStep(step_id="verify_rxo_rejection_and_events", action="verify_matching_blocking_incompatible_qos_and_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_sedp_rxo_and_ownership",
                carrier="qos_resource_loopback",
                parameters={"families": ["S2.B3"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s2-qos-raw/v1",
            "signals": [
                "target_rc",
                "sub_incompat_qos",
                "pub_incompat_qos",
                "test_rx",
                "qos_observations",
                "wire_receipts",
                "proc_peak",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["conformant_rxo_enforcement_and_accurate_incompatible_qos_status"],
            "anomaly_rules": list(S2_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S2_RULE_CONTRACT),
        evidence_policy={
            "persist_wire_receipts_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S2_SUPPORTED_RMWS),
        control_contract={"isolated_netns_and_private_shm": True, "post_stimulus_health_probe": True},
    )

    hist_res = SemanticTarget(
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        intent_and_scope=(
            "External/public blackbox History x ResourceLimits consistency validation (max_samples < depth, "
            "max_samples_per_instance < depth via public XML/wire), KEEP_LAST(K) & TRANSIENT_LOCAL late-joiner "
            "exact retention count (same-RMW & cross-RMW), KEEP_ALL saturation drain recovery, >100-parameter "
            "ContentFilteredTopic resource limits, 2,048 unique PID_KEY_HASH multi-instance flood, WITH_KEY/NO_KEY "
            "mismatch, and extreme ResourceLimits OOM guards (DDS_three S2.B3, S2.B4)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s2.history_resource_and_instance_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_history_resource_target", action="start_ros2_node_with_history_or_xml_resource_profile"),
            StateStep(step_id="apply_overwrite_late_join_or_key_flood", action="execute_burst_overwrite_late_join_cft_or_2048_key_flood"),
            StateStep(step_id="verify_retention_and_resource_bounds", action="verify_exact_retention_window_oom_guard_and_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_history_resource_and_keyed_instances",
                carrier="qos_resource_loopback",
                parameters={"families": ["S2.B3", "S2.B4"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s2-qos-raw/v1",
            "signals": [
                "target_rc",
                "test_rx",
                "test_rx_count",
                "qos_observations",
                "wire_receipts",
                "proc_peak",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["consistent_resource_validation_exact_retention_and_bounded_memory"],
            "anomaly_rules": list(S2_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S2_RULE_CONTRACT),
        evidence_policy={
            "persist_wire_receipts_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S2_SUPPORTED_RMWS),
        control_contract={"isolated_netns_and_private_shm": True, "post_stimulus_health_probe": True},
    )

    return {
        QOS_COMPATIBILITY_OWNERSHIP_TARGET: rxo_own,
        QOS_HISTORY_RESOURCE_INSTANCE_TARGET: hist_res,
    }
