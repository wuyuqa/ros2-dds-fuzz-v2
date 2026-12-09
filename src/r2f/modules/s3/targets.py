"""Semantic targets for S3_RTPS_DELIVERY_TEMPORAL."""

from __future__ import annotations

from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep

DELIVERY_CONTROL_SM_TARGET = "delivery.rtps_control_sm.fuzz_v1"
DELIVERY_TEMPORAL_QOS_TARGET = "delivery.temporal_qos.fuzz_v1"

S3_EXECUTION_ORDER = (DELIVERY_CONTROL_SM_TARGET, DELIVERY_TEMPORAL_QOS_TARGET)
S3_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]

S3_RULE_CONTRACT = {
    "delivery.endpoint_signal_crash": "Publisher or subscriber terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/OOM).",
    "delivery.endpoint_hang_or_deadlock": "Publisher or subscriber hung/deadlocked (teardown timeout or post-mutation health failure).",
    "delivery.retransmit_storm_amplification": "Injected RTPS control message(s) triggered excessive retransmit storm (>50x packets) or CPU spin.",
    "delivery.resource_exhaustion_spike": "Publisher or subscriber exhibited excessive memory (VmRSS >= 64 MiB) or FD spike.",
    "delivery.late_joiner_or_visibility_violation": "TRANSIENT_LOCAL late joiner missed expected history or unexpected visibility corruption occurred.",
    "delivery.temporal_qos_callback_violation": "Deadline/Liveliness/Lifespan QoS event callback contract violated.",
    "delivery.cross_rmw_differential": "Divergent safety or control state-machine outcome across Fast DDS vs Cyclone DDS.",
}


def s3_targets() -> dict[str, SemanticTarget]:
    """Return canonical SemanticTarget definitions for S3 RTPS delivery & temporal fuzzing."""
    ctrl = SemanticTarget(
        target_id=DELIVERY_CONTROL_SM_TARGET,
        intent_and_scope=(
            "Bidirectional blackbox RTPS HEARTBEAT/ACKNACK/GAP/NACK_FRAG/HEARTBEAT_FRAG "
            "control state-machine and history/cache eviction robustness across Reader and Writer "
            "(DDS_three S3.B1, S3.B4)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s3.bidirectional_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="capture_bidir", action="capture_rtps_data_and_acknack"),
            StateStep(step_id="inject_control", action="inject_mutated_rtps_control_sequence"),
            StateStep(step_id="verify_dual_health", action="verify_pub_sub_health_and_traffic"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="rtps_control_state_machine",
                carrier="rtps_delivery_loopback",
                parameters={"families": ["S3.B1", "S3.B4"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s3-delivery-raw/v1",
            "signals": ["subscriber_exit", "publisher_exit", "wire_traffic", "sub_proc_metrics", "pub_proc_metrics", "rx_events"],
        },
        expected_effect_set={
            "safe_outcomes": ["control_handled_cleanly_health_ok"],
            "anomaly_rules": list(S3_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S3_RULE_CONTRACT),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S3_SUPPORTED_RMWS),
        control_contract={"post_mutation_health_probes": 5, "dual_endpoint_monitoring": True},
    )

    temporal = SemanticTarget(
        target_id=DELIVERY_TEMPORAL_QOS_TARGET,
        intent_and_scope=(
            "Blackbox ROS 2 TRANSIENT_LOCAL late-joiner visibility, Deadline/Liveliness/Lifespan "
            "timers, INFO_TS extremes, and QoS event callback consistency (DDS_three S3.B2, S3.B3)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s3.temporal_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="setup_qos", action="create_temporal_qos_pub_sub_with_callbacks"),
            StateStep(step_id="perturb_temporal", action="apply_temporal_or_control_perturbation"),
            StateStep(step_id="verify_callbacks_and_health", action="verify_qos_callbacks_and_visibility"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="rtps_temporal_qos",
                carrier="rtps_delivery_loopback",
                parameters={"families": ["S3.B2", "S3.B3"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s3-delivery-raw/v1",
            "signals": ["sub_qos_events", "pub_qos_events", "rx_events", "subscriber_exit", "publisher_exit"],
        },
        expected_effect_set={
            "safe_outcomes": ["temporal_contract_satisfied"],
            "anomaly_rules": list(S3_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S3_RULE_CONTRACT),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S3_SUPPORTED_RMWS),
        control_contract={"post_mutation_health_probes": 5, "qos_callbacks_mounted": True},
    )

    return {
        DELIVERY_CONTROL_SM_TARGET: ctrl,
        DELIVERY_TEMPORAL_QOS_TARGET: temporal,
    }
