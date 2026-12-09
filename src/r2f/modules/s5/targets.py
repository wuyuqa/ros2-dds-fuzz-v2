"""Semantic targets for S5_WIRE_CDR_PAYLOAD."""

from __future__ import annotations

from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep

WIRE_CDR_BOUNDS_TARGET = "wire.cdr_payload_bounds.fuzz_v1"
WIRE_CDR_INTEROP_TARGET = "wire.cdr_layout_interop.fuzz_v1"

S5_EXECUTION_ORDER = (WIRE_CDR_BOUNDS_TARGET, WIRE_CDR_INTEROP_TARGET)
S5_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]


def s5_targets() -> dict[str, SemanticTarget]:
    """Return canonical SemanticTarget definitions for S5 wire CDR fuzzing."""
    bounds = SemanticTarget(
        target_id=WIRE_CDR_BOUNDS_TARGET,
        intent_and_scope=(
            "Blackbox RTPS DATA/DATA_FRAG wire CDR size, bounds, primitive normalization, "
            "key-flag, and fragmentation robustness across public ROS 2 subscriptions "
            "(DDS_three S5.B2, S5.B3, S5.B4, S5.B5)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s5.loopback_matched",
                fact="template_captured",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="capture_seed", action="capture_authentic_rtps_data"),
            StateStep(step_id="inject_wire", action="inject_mutated_rtps_udp"),
            StateStep(step_id="health_probe", action="verify_post_mutation_delivery"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="rtps_cdr_bounds",
                carrier="rtps_wire_loopback",
                parameters={"families": ["S5.B2", "S5.B3", "S5.B4", "S5.B5"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s5-wire-raw/v1",
            "signals": ["subscriber_exit", "rx_events", "health_probe", "injected_packets"],
        },
        expected_effect_set={
            "safe_outcomes": ["rejected_cleanly_health_ok", "valid_accepted_health_ok"],
            "anomaly_rules": [
                "wire.subscriber_signal_crash",
                "wire.post_mutation_dos",
                "wire.malformed_payload_accepted",
                "wire.cross_rmw_differential",
            ],
        },
        rule_contract={
            "wire.subscriber_signal_crash": "Subscriber terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/etc.).",
            "wire.post_mutation_dos": "Subscriber failed to deliver post-mutation healthy probes (DoS/hang).",
            "wire.malformed_payload_accepted": "Invalid/corrupted CDR wire payload accepted and delivered to callback.",
            "wire.cross_rmw_differential": "Divergent acceptance/rejection or safety outcome across Fast DDS vs Cyclone DDS.",
        },
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
        },
        rmw_applicability=list(S5_SUPPORTED_RMWS),
        control_contract={"post_mutation_health_probes": 5},
    )

    interop = SemanticTarget(
        target_id=WIRE_CDR_INTEROP_TARGET,
        intent_and_scope=(
            "Blackbox RTPS DATA CDR/XCDR encapsulation, endianness, alignment padding, "
            "and cross-RMW layout interoperability (DDS_three S5.B1)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s5.loopback_matched",
                fact="template_captured",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="capture_seed", action="capture_authentic_rtps_data"),
            StateStep(step_id="inject_wire", action="inject_mutated_rtps_udp"),
            StateStep(step_id="health_probe", action="verify_post_mutation_delivery"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="rtps_cdr_layout",
                carrier="rtps_wire_loopback",
                parameters={"families": ["S5.B1"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s5-wire-raw/v1",
            "signals": ["subscriber_exit", "rx_events", "health_probe", "injected_packets"],
        },
        expected_effect_set={
            "safe_outcomes": ["rejected_cleanly_health_ok", "valid_accepted_health_ok"],
            "anomaly_rules": [
                "wire.subscriber_signal_crash",
                "wire.post_mutation_dos",
                "wire.malformed_payload_accepted",
                "wire.cross_rmw_differential",
            ],
        },
        rule_contract={
            "wire.subscriber_signal_crash": "Subscriber terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/etc.).",
            "wire.post_mutation_dos": "Subscriber failed to deliver post-mutation healthy probes (DoS/hang).",
            "wire.malformed_payload_accepted": "Invalid/corrupted CDR wire payload accepted and delivered to callback.",
            "wire.cross_rmw_differential": "Divergent acceptance/rejection or safety outcome across Fast DDS vs Cyclone DDS.",
        },
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
        },
        rmw_applicability=list(S5_SUPPORTED_RMWS),
        control_contract={"post_mutation_health_probes": 5},
    )

    return {
        WIRE_CDR_BOUNDS_TARGET: bounds,
        WIRE_CDR_INTEROP_TARGET: interop,
    }
