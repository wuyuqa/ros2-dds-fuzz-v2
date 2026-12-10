"""Semantic targets for S8_ENTITY_API_LIFECYCLE_STATUS."""

from __future__ import annotations

from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep

LIFECYCLE_ENTITY_CALLBACK_TARGET = "lifecycle.entity_callback_executor.fuzz_v1"
LIFECYCLE_SERVICE_ACTION_TARGET = "lifecycle.service_action_binding.fuzz_v1"

S8_EXECUTION_ORDER = (
    LIFECYCLE_ENTITY_CALLBACK_TARGET,
    LIFECYCLE_SERVICE_ACTION_TARGET,
)
S8_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]

S8_RULE_CONTRACT = {
    "lifecycle.process_signal_crash": (
        "Target ROS 2 node terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGFPE) "
        "under external lifecycle, discovery, callback, or wire stimulus."
    ),
    "lifecycle.executor_or_teardown_deadlock": (
        "Target executor, WaitSet, or teardown deadlocked/timed out or ceased answering post-stimulus health probes."
    ),
    "lifecycle.callback_count_or_order_violation": (
        "Status/QoS event callback dispatch crashed (e.g. InvalidHandle), failed Matched current_count==0 "
        "zero-conservation after external peers exited, or overflowed message_lost counters."
    ),
    "lifecycle.service_action_state_violation": (
        "ActionServer or ServiceServer dropped mandatory responses (e.g. duplicate goal_id SendGoal hang), "
        "produced invalid terminal status transitions, or became unresponsive."
    ),
    "lifecycle.api_contract_or_error_state_corrupt": (
        "RTPS INFO_TS -> SampleInfo source_timestamp arithmetic corrupted/dropped valid samples, "
        "or dynamic filter reconfiguration left subscription state corrupted."
    ),
    "lifecycle.resource_handle_or_memory_leak": (
        "Target process exhibited excessive memory growth (VmRSS >= 64 MiB) or file-descriptor leak (FD delta >= 48)."
    ),
    "lifecycle.cross_rmw_differential": (
        "Divergent lifecycle, callback, executor, or session state-machine outcome across Fast DDS vs Cyclone DDS."
    ),
}


def s8_targets() -> dict[str, SemanticTarget]:
    """Return canonical SemanticTarget definitions for S8 external blackbox fuzzing."""
    entity_cb = SemanticTarget(
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        intent_and_scope=(
            "External blackbox entity lifecycle transitions, Listener/QoS EventCallbacks conservation, "
            "SingleThreaded/MultiThreaded/EventsExecutor & WaitSet concurrency, and teardown memory hygiene "
            "(DDS_three S8.B1, S8.B2, S8.B3, S8.B5)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s8.target_and_stimulus_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_target", action="start_standard_ros2_target_node_with_callbacks"),
            StateStep(step_id="apply_external_stimulus", action="drive_external_peer_churn_and_lifecycle_transitions"),
            StateStep(step_id="verify_quiescence", action="verify_matched_zero_conservation_and_post_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_lifecycle_callback_stimulus",
                carrier="rcl_lifecycle_loopback",
                parameters={"families": ["S8.B1", "S8.B2", "S8.B3", "S8.B5"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s8-lifecycle-raw/v1",
            "signals": [
                "target_exit",
                "target_summary",
                "peer_receipt",
                "proc_metrics",
                "sub_matched_events",
                "pub_matched_events",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["clean_callbacks_zero_conservation_and_health_ok"],
            "anomaly_rules": list(S8_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S8_RULE_CONTRACT),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S8_SUPPORTED_RMWS),
        control_contract={"quiet_settle_sec": 0.42, "separate_pub_sub_topics_no_self_match": True},
    )

    srv_act = SemanticTarget(
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        intent_and_scope=(
            "External blackbox ActionServer SendGoal/CancelGoal/GetResult concurrency, ServiceServer "
            "introspection & abrupt client drop, RTPS INFO_TS -> SampleInfo timestamp conversion, and "
            "service-driven dynamic filter error recovery (DDS_three S8.B4)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s8.session_and_stimulus_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_target_services", action="start_standard_ros2_service_action_and_sub_node"),
            StateStep(step_id="apply_session_or_wire_stimulus", action="drive_external_action_service_or_info_ts_sequence"),
            StateStep(step_id="verify_session_invariants", action="verify_responses_timestamps_and_post_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_service_action_wire_stimulus",
                carrier="rcl_lifecycle_loopback",
                parameters={"families": ["S8.B4"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s8-lifecycle-raw/v1",
            "signals": [
                "target_exit",
                "rx_source_timestamps",
                "duplicate_goal_results",
                "action_race_statuses",
                "filter_errors",
                "post_health",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["session_and_sample_info_contracts_satisfied"],
            "anomaly_rules": list(S8_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S8_RULE_CONTRACT),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S8_SUPPORTED_RMWS),
        control_contract={"post_stimulus_health_probe": True},
    )

    return {
        LIFECYCLE_ENTITY_CALLBACK_TARGET: entity_cb,
        LIFECYCLE_SERVICE_ACTION_TARGET: srv_act,
    }
