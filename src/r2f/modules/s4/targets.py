"""Semantic targets for S4_TYPE_SCHEMA_XTYPES."""

from __future__ import annotations

from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep

XTYPES_DISCOVERY_NEGOTIATION_TARGET = "xtypes.type_discovery_and_negotiation.fuzz_v1"
XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET = "xtypes.schema_evolution_and_introspection.fuzz_v1"

S4_EXECUTION_ORDER = (
    XTYPES_DISCOVERY_NEGOTIATION_TARGET,
    XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
)
S4_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]

S4_RULE_CONTRACT = {
    "xtypes.endpoint_signal_crash": (
        "Target ROS 2 node terminated with fatal signal (SIGSEGV/SIGABRT/SIGBUS/SIGILL/SIGFPE) "
        "during external SEDP XTypes, builtin TypeLookup, RIHS01 TypeHash, or GetTypeDescription processing."
    ),
    "xtypes.endpoint_hang_or_deadlock": (
        "Target node hung, timed out, or ceased answering post-stimulus DDS health or GetTypeDescription probes."
    ),
    "xtypes.must_understand_or_schema_violation_accepted": (
        "Target accepted SEDP TypeInformation/TypeObject or TypeLookup payload violating OMG DDS-XTypes v1.3 "
        "PL_CDR2 EMHEADER must_understand (M=1) or structural DHEADER/dependency rules and matched endpoints."
    ),
    "xtypes.type_mismatch_false_match_or_coercion_breach": (
        "Target matched and delivered samples across incompatible RIHS01_ type hashes, incompatible "
        "PID_DATA_REPRESENTATION encodings, conflicting PID_TYPE_NAME, or force_type_validation=True constraints."
    ),
    "xtypes.type_hash_or_graph_introspection_corrupt": (
        "ROS 2 discovery graph topic_type_hash projection threw an exception / exposed unsanitized malformed "
        "type hashes, cross-RMW complex schema interop failed, or /get_type_description violated its request contract."
    ),
    "xtypes.resource_amplification_spike": (
        "Target process exhibited excessive memory growth (VmRSS >= 64 MiB or VmSize >= 512 MiB) "
        "or file-descriptor leak (FD delta >= 48) under XTypes / TypeLookup / TypeDescription stimuli."
    ),
    "xtypes.cross_rmw_differential": (
        "Divergent XTypes discovery, schema evolution, TypeLookup, or RIHS01 matching behavior across "
        "Fast DDS vs Cyclone DDS."
    ),
}


def s4_targets() -> dict[str, SemanticTarget]:
    """Return canonical SemanticTarget definitions for S4 external blackbox fuzzing."""
    disc_neg = SemanticTarget(
        target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
        intent_and_scope=(
            "External blackbox SEDP TypeInformation (0x0075), TypeObject (0x0072), builtin TypeLookup "
            "(0x000300c3..0x000301c4), ROS 2 Jazzy RIHS01_ TypeHash matching/projection, DataRepresentation (0x0073), "
            "TypeConsistencyEnforcement (0x0074), and cross-RMW complex schema interoperability "
            "(DDS_three S4.B2, S4.B3)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s4.discovery_templates_and_stimulus_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_xtypes_target", action="start_ros2_node_with_type_description_and_event_callbacks"),
            StateStep(step_id="inject_xtypes_discovery_or_typelookup", action="dispatch_external_sedp_xtypes_or_typelookup_sequence"),
            StateStep(step_id="verify_matching_and_graph_hashes", action="verify_rxo_matching_type_hash_projection_and_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_xtypes_discovery_negotiation",
                carrier="xtypes_schema_loopback",
                parameters={"families": ["S4.B2", "S4.B3"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s4-xtypes-raw/v1",
            "signals": [
                "target_rc",
                "test_sub_matched",
                "out_pub_matched",
                "incompat_qos",
                "incompat_type",
                "graph_snapshot",
                "wire_receipts",
                "proc_peak",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["conformant_xtypes_negotiation_and_clean_health"],
            "anomaly_rules": list(S4_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S4_RULE_CONTRACT),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S4_SUPPORTED_RMWS),
        control_contract={"isolated_netns_loopback": True, "post_stimulus_health_probe": True},
    )

    schema_intro = SemanticTarget(
        target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
        intent_and_scope=(
            "External blackbox runtime TypeObject/TypeSource bounds, XCDR2 PL_CDR2 EMHEADER must_understand (M=1), "
            "@mutable member omission/duplication/reordering, out-of-domain XTypes enum/union discriminators, "
            "cyclic TypeIdentifier/TypeDescription graphs, and ROS 2 Jazzy /get_type_description service conformance "
            "(DDS_three S4.B1, S4.B4, S4.B5)."
        ),
        target_revision=0,
        state_preconditions=[
            StateCondition(
                condition_id="s4.schema_service_and_stimulus_ready",
                fact="preconditions_passed",
                operator="eq",
                expected=True,
            )
        ],
        state_steps=[
            StateStep(step_id="boot_xtypes_introspection_target", action="start_ros2_node_exposing_get_type_description_service"),
            StateStep(step_id="apply_schema_or_service_stimulus", action="dispatch_pl_cdr2_schema_variants_or_gtd_requests"),
            StateStep(step_id="verify_schema_and_introspection_contracts", action="verify_schema_rejection_gtd_contract_and_health"),
        ],
        mutation_slots=[
            MutationSlot(
                mutation_kind="external_xtypes_schema_and_introspection",
                carrier="xtypes_schema_loopback",
                parameters={"families": ["S4.B1", "S4.B4", "S4.B5"]},
            )
        ],
        observation_contract={
            "raw_schema": "r2f.s4-xtypes-raw/v1",
            "signals": [
                "target_rc",
                "gtd_results",
                "gtd_health_ok",
                "desc_rx",
                "graph_snapshot",
                "proc_peak",
            ],
        },
        expected_effect_set={
            "safe_outcomes": ["conformant_schema_rejection_and_introspection_binding"],
            "anomaly_rules": list(S4_RULE_CONTRACT.keys()),
        },
        rule_contract=dict(S4_RULE_CONTRACT),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S4_SUPPORTED_RMWS),
        control_contract={"isolated_netns_loopback": True, "post_stimulus_health_probe": True},
    )

    return {
        XTYPES_DISCOVERY_NEGOTIATION_TARGET: disc_neg,
        XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET: schema_intro,
    }
