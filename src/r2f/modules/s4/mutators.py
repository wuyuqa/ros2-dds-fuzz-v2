"""Pure external blackbox Depth-1 operators and Depth-2+ compositional evolution for S4_TYPE_SCHEMA_XTYPES."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
from typing import Any, Mapping

from .targets import (
    XTYPES_DISCOVERY_NEGOTIATION_TARGET,
    XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
)


@dataclass(frozen=True)
class S4Operator:
    operator_id: str
    family: str
    target_id: str
    capabilities: tuple[str, ...]
    description: str
    wire_steps: tuple[dict[str, Any], ...] = ()
    peer_config: dict[str, Any] = field(default_factory=dict)
    target_overrides: dict[str, Any] = field(default_factory=dict)
    cross_rmw_peer: bool = False
    oracle_expectations: dict[str, Any] = field(default_factory=dict)


def _build_operators() -> dict[str, S4Operator]:
    ops = [
        # --- S4.B1: Runtime TypeObject / TypeSource / typedef structural bounds ---
        S4Operator(
            operator_id="b1_type_object_deep_scope_typedef_bounds",
            family="S4.B1",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B1.runtime_type_source_schema_bounds",),
            description="SEDP PID_TYPE_OBJECT (0x0072) with 96-level nested module scope and truncated member array",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_object_mode": "deep_scope_typedef_bounds",
                    "delay_ms": 80,
                },
            ),
        ),
        # --- S4.B2: TypeInformation, TypeObject, builtin TypeLookup & RIHS01 TypeHash ---
        S4Operator(
            operator_id="b2_sedp_type_info_huge_dep_count",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.sedp_type_information_corrupt",),
            description="SEDP PID_TYPE_INFORMATION (0x0075) declaring 0x3FFFFFFF dependent_typeid_count with 1 element",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {"mode": "huge_dependent_count"},
                    "delay_ms": 80,
                },
                {"kind": "user_data_cdr", "slot": 1, "eid_hex": "00004103", "text": "TI_HUGE_DEP_RX", "delay_ms": 55},
            ),
        ),
        S4Operator(
            operator_id="b2_sedp_type_info_truncated_dheader",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.sedp_type_information_corrupt",),
            description="SEDP PID_TYPE_INFORMATION (0x0075) outer DHEADER claiming 8192 bytes truncated to 28 bytes",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {"mode": "truncated_dheader"},
                    "delay_ms": 80,
                },
                {"kind": "user_data_cdr", "slot": 1, "eid_hex": "00004103", "text": "TI_TRUNC_DH_RX", "delay_ms": 55},
            ),
            oracle_expectations={"expect_corrupt_typeinfo_reject": True},
        ),
        S4Operator(
            operator_id="b2_sedp_type_object_zlib_corrupt",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.sedp_type_object_zlib_and_kind",),
            description="SEDP PID_TYPE_OBJECT (0x0072) with corrupted deflate stream and oversized uncompressed claim",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_object_mode": "zlib_corrupt_header",
                    "delay_ms": 80,
                },
            ),
        ),
        S4Operator(
            operator_id="b2_sedp_type_object_conflicting_flags",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.sedp_type_object_zlib_and_kind",),
            description="SEDP PID_TYPE_OBJECT (0x0072) setting mutually exclusive IS_FINAL|IS_APPENDABLE|IS_MUTABLE flags",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_object_mode": "invalid_type_flags",
                    "type_info": {"mode": "authentic"},
                    "delay_ms": 80,
                },
            ),
        ),
        S4Operator(
            operator_id="b2_typelookup_req_oversized_tid_seq",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.typelookup_builtin_request_reply",),
            description="Builtin TypeLookup Request (0x300c3->0x300c4) claiming 1048576 TypeIdentifiers in CDR_LE & D_CDR2",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {"kind": "typelookup_req", "slot": 1, "mode": "oversized_tid_seq", "encap": "cdr_le", "delay_ms": 45},
                {"kind": "typelookup_req", "slot": 1, "mode": "oversized_tid_seq", "encap": "d_cdr2", "delay_ms": 60},
            ),
        ),
        S4Operator(
            operator_id="b2_typelookup_reply_unsolicited_cyclic_pair",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.typelookup_builtin_request_reply",),
            description="Unsolicited builtin TypeLookup Reply (0x301c3->0x301c4) with cyclic TypeObject pair & invalid remoteEx",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {"kind": "typelookup_rep", "slot": 1, "mode": "reply_cyclic_type_pair", "encap": "cdr_le", "delay_ms": 45},
                {"kind": "typelookup_rep", "slot": 1, "mode": "reply_unknown_exception_disc", "encap": "d_cdr2", "delay_ms": 60},
            ),
        ),
        S4Operator(
            operator_id="b2_rihs_invalid_version_and_short_hex",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.ros2_rihs01_type_hash_tamper",),
            description="SEDP PID_USER_DATA advertising invalid RIHS99_deadbeef; and truncated RIHS01_1234; type hashes",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "user_data_typehash": "RIHS99_deadbeef;",
                    "delay_ms": 50,
                },
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004203",
                    "user_data_typehash": "RIHS01_1234;",
                    "delay_ms": 70,
                },
            ),
            oracle_expectations={"expect_malformed_rihs_sanitized": True},
        ),
        S4Operator(
            operator_id="b2_rihs_non_utf8_and_unterminated",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.ros2_rihs01_type_hash_tamper",),
            description="SEDP PID_USER_DATA with non-UTF-8 bytes, embedded NUL, and missing semicolon in typehash token",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "user_data_typehash_hex": "5249485330315fff80fe006261645f6e6f5f73656d69",
                    "delay_ms": 85,
                },
            ),
            oracle_expectations={"expect_malformed_rihs_sanitized": True},
        ),
        S4Operator(
            operator_id="b2_same_type_name_conflicting_rihs01_hash",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.type_name_hash_mismatch_coercion",),
            description="Isolated test: identical PID_TYPE_NAME (String_) with conflicting valid-format RIHS01_fff... hash",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 75},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "user_data_typehash": "RIHS01_" + ("f" * 64) + ";",
                    "delay_ms": 95,
                },
                {
                    "kind": "user_data_cdr",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "text": "CONFLICTING_RIHS01_DELIVERED",
                    "delay_ms": 65,
                },
            ),
            oracle_expectations={"expect_rihs01_mismatch_reject": True},
        ),
        S4Operator(
            operator_id="b2_diff_type_name_int32_vs_string_coercion",
            family="S4.B2",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B2.type_name_hash_mismatch_coercion",),
            description="Remote writer advertising Int32_ PID_TYPE_NAME on target String_ subscription topic",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 75},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "dds_type": "std_msgs::msg::dds_::Int32_",
                    "delay_ms": 90,
                },
                {
                    "kind": "user_data_cdr",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "payload_mode": "raw_int64_mismatch",
                    "text": "UNUSED",
                    "delay_ms": 60,
                },
            ),
            oracle_expectations={"expect_diff_typename_reject": True},
        ),
        # --- S4.B3: DataRepresentation, TypeConsistencyEnforcement & Cross-RMW Schema Interop ---
        S4Operator(
            operator_id="b3_datarep_xml_only_mismatch",
            family="S4.B3",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B3.data_representation_xcdr1_xcdr2_mismatch",),
            description="Isolated test: remote writer offering only XML_DATA_REPRESENTATION (1) in PID_DATA_REPRESENTATION (0x0073)",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 75},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "data_representation": [1],
                    "delay_ms": 95,
                },
                {
                    "kind": "user_data_cdr",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "text": "XML_ONLY_DATAREP_DELIVERED",
                    "delay_ms": 65,
                },
            ),
            oracle_expectations={"expect_datarep_mismatch_reject": True},
        ),
        S4Operator(
            operator_id="b3_datarep_unknown_id_and_empty_seq",
            family="S4.B3",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B3.data_representation_xcdr1_xcdr2_mismatch",),
            description="Remote writer offering unknown DataRepresentationId (0x7FFF) in PID_DATA_REPRESENTATION (0x0073)",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 75},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "data_representation": [0x7FFF],
                    "delay_ms": 95,
                },
                {
                    "kind": "user_data_cdr",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "text": "UNKNOWN_DATAREP_DELIVERED",
                    "delay_ms": 65,
                },
            ),
            oracle_expectations={"expect_datarep_mismatch_reject": True},
        ),
        S4Operator(
            operator_id="b3_type_consistency_disallow_coercion_force_validation",
            family="S4.B3",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B3.type_consistency_enforcement_flags",),
            description="Remote reader requesting DISALLOW_TYPE_COERCION + force_type_validation=True against untyped ROS writer",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 75},
                {
                    "kind": "sedp_sub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004204",
                    "type_consistency": {
                        "kind": 0,
                        "prevent_type_widening": True,
                        "force_type_validation": True,
                    },
                    "delay_ms": 110,
                },
            ),
            oracle_expectations={"expect_force_type_validation_reject": True},
        ),
        S4Operator(
            operator_id="b3_type_consistency_writer_illegal_and_enum_oob",
            family="S4.B3",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=(
                "S4.B3.type_consistency_enforcement_flags",
                "S4.B4.enum_and_discriminator_out_of_domain",
            ),
            description="Reader PID_TYPE_CONSISTENCY_ENFORCEMENT kind=0x7FFF out-of-domain + illegal 0x0074 on Writer SEDP",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_sub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004204",
                    "type_consistency": {"kind": 0x7FFF, "force_type_validation": True},
                    "delay_ms": 50,
                },
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_consistency": {"kind": 99, "force_type_validation": True},
                    "delay_ms": 75,
                },
            ),
        ),
        S4Operator(
            operator_id="b3_cross_rmw_parameter_value_and_typedesc_interop",
            family="S4.B3",
            target_id=XTYPES_DISCOVERY_NEGOTIATION_TARGET,
            capabilities=("S4.B3.cross_rmw_complex_schema_interop",),
            description="Cross-RMW Fast DDS <-> Cyclone DDS ParameterValue, TypeDescription & GetTypeDescription interop",
            cross_rmw_peer=True,
            peer_config={
                "send_complex_samples": True,
                "complex_sample_count": 4,
                "type_description_msg_mode": "self_cycle",
                "gtd_requests": [
                    {
                        "tag": "cross_rmw_gtd_pv",
                        "type_name": "rcl_interfaces/msg/ParameterValue",
                        "hash_source": "discovered_pv",
                        "include_type_sources": False,
                        "expect_reject": False,
                    }
                ],
            },
            oracle_expectations={"cross_rmw_interop_check": True},
        ),
        # --- S4.B4: Schema Evolution Rules: EMHEADER must_understand, @mutable, enum/union, cyclic ---
        S4Operator(
            operator_id="b4_sedp_type_info_emheader_must_understand_unknown",
            family="S4.B4",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B4.xcdr2_emheader_must_understand_unknown_member",),
            description="Isolated test: SEDP PID_TYPE_INFORMATION (0x0075) carrying PL_CDR2 EMHEADER1 M=1 unknown MemberId 0x0FFF",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 75},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {
                        "mode": "must_understand_unknown_member",
                        "unknown_member_id": 0x0FFF,
                        "lc": 4,
                    },
                    "delay_ms": 95,
                },
                {
                    "kind": "user_data_cdr",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "text": "MUST_UNDERSTAND_BYPASSED",
                    "delay_ms": 65,
                },
            ),
            oracle_expectations={"expect_must_understand_reject": True},
        ),
        S4Operator(
            operator_id="b4_typelookup_pl_cdr2_invalid_lc_must_understand",
            family="S4.B4",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B4.xcdr2_emheader_must_understand_unknown_member",),
            description="Builtin TypeLookup PL_CDR2 request + SEDP TypeInformation with M=1 invalid LC=7 length mismatch",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "typelookup_req",
                    "slot": 1,
                    "mode": "must_understand_unknown_op",
                    "encap": "pl_cdr2",
                    "delay_ms": 50,
                },
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {"mode": "invalid_lc_length_mismatch"},
                    "delay_ms": 75,
                },
            ),
        ),
        S4Operator(
            operator_id="b4_sedp_type_info_omit_minimal_and_dup_reorder",
            family="S4.B4",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B4.xcdr2_mutable_member_omit_dup_reorder",),
            description="SEDP PID_TYPE_INFORMATION omitting required minimal (0x1001) and duplicating/reordering members",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {"mode": "omit_required_minimal"},
                    "delay_ms": 50,
                },
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004203",
                    "type_info": {"mode": "duplicate_and_reorder_members", "duplicate_pid": True},
                    "delay_ms": 75,
                },
            ),
        ),
        S4Operator(
            operator_id="b4_xtypes_invalid_equivalence_and_type_kind_disc",
            family="S4.B4",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B4.enum_and_discriminator_out_of_domain",),
            description="Out-of-domain EquivalenceKind (0xFE/0x00), TypeObject union discriminator (0xFE/0x7F) & TypeLookup _d",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {"mode": "invalid_equivalence_kind"},
                    "type_object_mode": "invalid_type_kind_disc",
                    "delay_ms": 55,
                },
                {"kind": "typelookup_req", "slot": 1, "mode": "unknown_union_disc", "encap": "cdr_le", "delay_ms": 60},
            ),
        ),
        S4Operator(
            operator_id="b4_cyclic_type_info_and_typelookup_deps",
            family="S4.B4",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=(
                "S4.B4.recursive_or_cyclic_type_description_msg",
                "S4.B2.typelookup_builtin_request_reply",
            ),
            description="Mutual cyclic dependent_typeids in PID_TYPE_INFORMATION + cyclic TypeLookup getTypeDependencies",
            wire_steps=(
                {"kind": "spdp_announce", "slot": 1, "delay_ms": 70},
                {
                    "kind": "sedp_pub_xtypes",
                    "slot": 1,
                    "eid_hex": "00004103",
                    "type_info": {"mode": "cyclic_self_dependency"},
                    "delay_ms": 55,
                },
                {"kind": "typelookup_req", "slot": 1, "mode": "get_deps_self_cycle", "encap": "cdr_le", "delay_ms": 65},
            ),
        ),
        S4Operator(
            operator_id="b4_recursive_type_description_msg_contradictory_bounds",
            family="S4.B4",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=(
                "S4.B4.recursive_or_cyclic_type_description_msg",
                "S4.B1.runtime_type_source_schema_bounds",
            ),
            description="ROS 2 TypeDescription message carrying Alpha<->Beta cycle, FieldType=254, and 0xFFFFFFFF capacities",
            peer_config={"type_description_msg_mode": "contradictory_capacity"},
        ),
        # --- S4.B5: ROS 2 Jazzy GetTypeDescription Service Conformance & Concurrent Churn ---
        S4Operator(
            operator_id="b5_gtd_malformed_hashes_and_nul_probe",
            family="S4.B5",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B5.get_type_description_malformed_hash_probe",),
            description="External /get_type_description queries with empty, RIHS00_, RIHS99_, truncated, 4KB, NUL & valid hashes",
            peer_config={
                "gtd_requests": [
                    {"tag": "empty_hash", "type_name": "std_msgs/msg/String", "type_hash": "", "expect_reject": True},
                    {
                        "tag": "rihs00_ver",
                        "type_name": "std_msgs/msg/String",
                        "type_hash": "RIHS00_" + ("0" * 64),
                        "expect_reject": True,
                    },
                    {
                        "tag": "rihs99_ver",
                        "type_name": "std_msgs/msg/String",
                        "type_hash": "RIHS99_" + ("a" * 64),
                        "expect_reject": True,
                    },
                    {
                        "tag": "truncated_rihs01",
                        "type_name": "std_msgs/msg/String",
                        "type_hash": "RIHS01_deadbeef",
                        "expect_reject": True,
                    },
                    {
                        "tag": "oversized_4k",
                        "type_name": "std_msgs/msg/String",
                        "type_hash": "RIHS01_" + ("a" * 4096),
                        "expect_reject": True,
                    },
                    {
                        "tag": "embedded_nul",
                        "type_name": "std_msgs/msg/String",
                        "type_hash": "RIHS01_\x00" + ("b" * 62),
                        "expect_reject": True,
                    },
                    {
                        "tag": "valid_pv_with_sources",
                        "type_name": "rcl_interfaces/msg/ParameterValue",
                        "hash_source": "discovered_pv",
                        "include_type_sources": True,
                        "expect_reject": False,
                    },
                ]
            },
        ),
        S4Operator(
            operator_id="b5_gtd_type_name_hash_binding_mismatch",
            family="S4.B5",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B5.get_type_description_malformed_hash_probe",),
            description="External /get_type_description query pairing mismatched or illegal type_name with ParameterValue's RIHS01 hash",
            peer_config={
                "gtd_requests": [
                    {
                        "tag": "cross_type_name_mismatch",
                        "type_name": "std_msgs/msg/String",
                        "hash_source": "discovered_pv",
                        "include_type_sources": True,
                        "expect_reject": True,
                    },
                    {
                        "tag": "illegal_slash_type_name",
                        "type_name": "///invalid_pkg//msg//BadType///",
                        "hash_source": "discovered_pv",
                        "include_type_sources": False,
                        "expect_reject": True,
                    },
                ]
            },
        ),
        S4Operator(
            operator_id="b5_gtd_concurrent_multi_type_entity_churn",
            family="S4.B5",
            target_id=XTYPES_SCHEMA_EVOLUTION_INTROSPECTION_TARGET,
            capabilities=("S4.B5.get_type_description_concurrent_entity_churn",),
            description="Concurrent /get_type_description burst during MultiThreadedExecutor dynamic multi-type endpoint churn",
            target_overrides={"executor_mode": "multi_threaded"},
            peer_config={
                "concurrent_entity_churn": True,
                "send_complex_samples": True,
                "gtd_requests": [
                    {
                        "tag": f"churn_pv_{i}",
                        "type_name": "rcl_interfaces/msg/ParameterValue",
                        "hash_source": "discovered_pv",
                        "include_type_sources": (i % 2 == 0),
                        "expect_reject": False,
                    }
                    for i in range(4)
                ]
                + [
                    {
                        "tag": f"churn_td_{i}",
                        "type_name": "type_description_interfaces/msg/TypeDescription",
                        "hash_source": "discovered_typedesc",
                        "include_type_sources": True,
                        "expect_reject": False,
                    }
                    for i in range(3)
                ]
                + [
                    {
                        "tag": "churn_unknown",
                        "type_name": "std_msgs/msg/String",
                        "type_hash": "RIHS01_" + ("e" * 64),
                        "include_type_sources": True,
                        "expect_reject": True,
                    }
                ],
            },
        ),
    ]
    return {op.operator_id: op for op in ops}


S4_OPERATORS: dict[str, S4Operator] = _build_operators()


def get_s4_operator(operator_id: str) -> S4Operator:
    if operator_id not in S4_OPERATORS:
        raise KeyError(f"Unknown S4 operator_id: {operator_id}")
    return S4_OPERATORS[operator_id]


def generate_s4_evolved_case(
    rng: random.Random,
    *,
    case_index: int,
    rmws: list[str],
    seed_pool: list[dict[str, Any]],
    chosen_op_ids: Sequence[str] | None = None,
    rmw_override: str | None = None,
) -> dict[str, Any]:
    """Synthesize a Depth-2 or Depth-3 compositional XTypes discovery + TypeLookup + GetTypeDescription case."""
    op_ids = sorted(S4_OPERATORS.keys())
    if chosen_op_ids:
        chosen_ids = [oid for oid in chosen_op_ids if oid in S4_OPERATORS][:3]
        if len(chosen_ids) < 2:
            for oid in op_ids:
                if oid not in chosen_ids:
                    chosen_ids.append(oid)
                if len(chosen_ids) >= 2:
                    break
        depth = len(chosen_ids)
        rmw = str(rmw_override) if rmw_override else rmws[case_index % len(rmws)]
    else:
        depth = rng.choice([2, 2, 3])
        if seed_pool and rng.random() < 0.65:
            parent = rng.choice(seed_pool)
            first_id = str(parent.get("operator_id") or rng.choice(op_ids))
            if first_id not in S4_OPERATORS:
                first_id = rng.choice(op_ids)
            rmw = str(rmw_override or parent.get("rmw") or rng.choice(rmws))
        else:
            first_id = rng.choice(op_ids)
            rmw = str(rmw_override) if rmw_override else rng.choice(rmws)

        chosen_ids = [first_id]
        while len(chosen_ids) < depth:
            nxt = rng.choice(op_ids)
            if nxt not in chosen_ids:
                chosen_ids.append(nxt)

    chosen_ops = [S4_OPERATORS[oid] for oid in chosen_ids]
    chain = "+".join(chosen_ids)
    caps: list[str] = []
    wire_steps: list[dict[str, Any]] = []
    gtd_requests: list[dict[str, Any]] = []
    target_overrides: dict[str, Any] = {}
    peer_config: dict[str, Any] = {}
    oracle_expectations: dict[str, Any] = {}
    cross_rmw = False

    for slot_idx, op in enumerate(chosen_ops, start=1):
        for c in op.capabilities:
            if c not in caps:
                caps.append(c)
        for ws in op.wire_steps:
            ws_copy = dict(ws)
            ws_copy["slot"] = slot_idx
            ws_copy["delay_ms"] = max(25, int(float(ws.get("delay_ms", 50)) * 0.7))
            wire_steps.append(ws_copy)
        if slot_idx < len(chosen_ops) and op.wire_steps and rng.random() < 0.4:
            wire_steps.append({"kind": "spdp_dispose", "slot": slot_idx, "delay_ms": 25})
        target_overrides.update(op.target_overrides)
        for pk, pv in op.peer_config.items():
            if pk == "gtd_requests":
                gtd_requests.extend([dict(x) for x in pv])
            else:
                peer_config[pk] = pv
        # Only inherit strict single-factor oracle_expectations when non-conflicting
        if len(chosen_ops) == 1:
            oracle_expectations.update(op.oracle_expectations)
        elif "expect_malformed_rihs_sanitized" in op.oracle_expectations:
            oracle_expectations["expect_malformed_rihs_sanitized"] = True
        if op.cross_rmw_peer:
            cross_rmw = True

    if gtd_requests:
        peer_config["gtd_requests"] = gtd_requests[:9]
    wire_steps = wire_steps[:9]

    peer_rmw = rmw
    if cross_rmw and len(rmws) >= 2:
        others = [r for r in rmws if r != rmw]
        if others:
            peer_rmw = others[0]

    primary = chosen_ops[0]
    return {
        "case_index": case_index,
        "depth": depth,
        "operator_id": primary.operator_id,
        "operator_chain": chain,
        "family": primary.family,
        "capabilities": caps,
        "target_id": primary.target_id,
        "rmw": rmw,
        "peer_rmw": peer_rmw,
        "wire_steps": wire_steps,
        "peer_config": peer_config,
        "target_overrides": target_overrides,
        "oracle_expectations": oracle_expectations,
        "seed": rng.randint(1, 1_000_000),
    }


class S4MutationProvider:
    """Materializes compiled S4 Scenario parameters into an XTypesSchemaCarrier specification."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(getattr(scenario, "parameters", {}) or {})
        nonce = str(params.get("nonce") or "s4000000")
        prefix = str(params.get("prefix") or f"/r2f_s4_{nonce[:8]}")
        return {
            "operator_id": str(params.get("operator_id") or ""),
            "operator_chain": str(params.get("operator_chain") or params.get("operator_id") or ""),
            "family": str(params.get("family") or "S4.B2"),
            "capabilities": list(params.get("capabilities") or []),
            "nonce": nonce,
            "peer_rmw": params.get("peer_rmw"),
            "base_topic": f"{prefix}/base",
            "test_topic": f"{prefix}/test",
            "complex_topic": f"{prefix}/pv",
            "desc_topic": f"{prefix}/td",
            "out_topic": f"{prefix}/out",
            "target_duration_sec": float(params.get("target_duration_sec", 2.95)),
            "oracle_expectations": dict(params.get("oracle_expectations") or {}),
            "mutation_spec": {
                "wire_steps": [dict(s) for s in (params.get("wire_steps") or [])],
                "peer_config": dict(params.get("peer_config") or {}),
                "target_overrides": dict(params.get("target_overrides") or {}),
            },
        }
