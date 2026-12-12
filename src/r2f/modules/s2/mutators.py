"""Taxonomy-grounded S2 QoS/RxO/OwnershipStrength/History/ResourceLimits/Keyed-Instance operators and evolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
from typing import Any, Mapping

from .targets import QOS_COMPATIBILITY_OWNERSHIP_TARGET, QOS_HISTORY_RESOURCE_INSTANCE_TARGET


@dataclass(frozen=True)
class S2OperatorSpec:
    operator_id: str
    family: str
    target_id: str
    capabilities: tuple[str, ...]
    qos_mode: str = "standard_sedp_rxo_and_key_flood"
    cross_rmw_peer: bool = False
    wire_steps: tuple[dict[str, Any], ...] = ()
    peer_config: Mapping[str, Any] = field(default_factory=dict)
    target_overrides: Mapping[str, Any] = field(default_factory=dict)
    oracle_expectations: Mapping[str, Any] = field(default_factory=dict)


S2_OPERATORS: dict[str, S2OperatorSpec] = {
    # =========================================================================
    # Pillar 1 (S2.B3): Extended SEDP RxO Compatibility & OwnershipStrength
    # =========================================================================
    "b3_rxo_ownership_exclusive_vs_shared_reject": S2OperatorSpec(
        operator_id="b3_rxo_ownership_exclusive_vs_shared_reject",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_ownership_kind_and_strength_arbitration",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "ownership_kind": 1,
                "ownership_strength": 50,
                "sample_text": "EXCL_BYPASS_SAMPLE",
                "sleep_after": 0.25,
            },
        ),
        oracle_expectations={
            "forbidden_rx_tags": ["EXCL_BYPASS_SAMPLE"],
            "expect_sub_incompat_qos": True,
        },
    ),
    "b3_xml_exclusive_ownership_strength_takeover": S2OperatorSpec(
        operator_id="b3_xml_exclusive_ownership_strength_takeover",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=(
            "S2.B3.rxo_ownership_kind_and_strength_arbitration",
            "S2.B3.xml_qos_profile_default_and_topic_override_merge",
        ),
        qos_mode="xml_resource_limits_and_ownership",
        peer_config={"xml_submode": "exclusive_ownership_strength_arbitration"},
        oracle_expectations={"check_exclusive_strength_arbitration": True},
    ),
    "b3_rxo_partition_nonmatching_silent_isolation": S2OperatorSpec(
        operator_id="b3_rxo_partition_nonmatching_silent_isolation",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_partition_wildcard_fnmatch_isolation",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "partitions": ["isolated_zone_alpha"],
                "sample_text": "PART_ISO_BYPASS_SAMPLE",
                "sleep_after": 0.25,
            },
        ),
        oracle_expectations={
            "forbidden_rx_tags": ["PART_ISO_BYPASS_SAMPLE"],
            "expect_partition_no_incompat_qos": True,
        },
    ),
    "b3_rxo_partition_wildcard_fnmatch_match": S2OperatorSpec(
        operator_id="b3_rxo_partition_wildcard_fnmatch_match",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_partition_wildcard_fnmatch_isolation",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "partitions": ["*"],
                "sample_text": "PART_WILDCARD_OK",
                "sleep_after": 0.25,
            },
        ),
        oracle_expectations={"expect_partition_no_incompat_qos": True},
    ),
    "b3_rxo_destination_order_by_source_vs_reception": S2OperatorSpec(
        operator_id="b3_rxo_destination_order_by_source_vs_reception",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_destination_order_and_presentation_matrix",),
        wire_steps=(
            {
                "kind": "sedp_rxo_reader",
                "destination_order_kind": 1,  # BY_SOURCE_TIMESTAMP > offered BY_RECEPTION_TIMESTAMP (0)
                "measure_out_sec": 0.55,
            },
        ),
        oracle_expectations={
            "expect_reader_rxo_rejected": True,
            "rxo_policy_label": "destination_order_by_source_timestamp",
        },
    ),
    "b3_rxo_presentation_group_coherent_ordered_reject": S2OperatorSpec(
        operator_id="b3_rxo_presentation_group_coherent_ordered_reject",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_destination_order_and_presentation_matrix",),
        wire_steps=(
            {
                "kind": "sedp_rxo_reader",
                "presentation": {"scope": 2, "coherent": True, "ordered": True},
                "measure_out_sec": 0.55,
            },
        ),
        oracle_expectations={
            "expect_reader_rxo_rejected": True,
            "rxo_policy_label": "presentation_scope_coherent_ordered",
        },
    ),
    "b3_rxo_presentation_topic_coherent_reject": S2OperatorSpec(
        operator_id="b3_rxo_presentation_topic_coherent_reject",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_destination_order_and_presentation_matrix",),
        wire_steps=(
            {
                "kind": "sedp_rxo_reader",
                "presentation": {"scope": 1, "coherent": True, "ordered": False},
                "measure_out_sec": 0.55,
            },
        ),
        oracle_expectations={
            "expect_reader_rxo_rejected": True,
            "rxo_policy_label": "presentation_scope_coherent_ordered",
        },
    ),
    "b3_rxo_latency_budget_and_lifespan_wire_bounds": S2OperatorSpec(
        operator_id="b3_rxo_latency_budget_and_lifespan_wire_bounds",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_latency_budget_lifespan_time_filter_bounds",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "latency_budget_sec": 10,
                "lifespan_sec": 0,
                "lifespan_frac": 1000,
                "sample_text": "LATENCY_LIFESPAN_SAMPLE",
                "sleep_after": 0.2,
            },
        ),
    ),
    "b3_rxo_negative_duration_and_time_based_filter_bounds": S2OperatorSpec(
        operator_id="b3_rxo_negative_duration_and_time_based_filter_bounds",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.rxo_latency_budget_lifespan_time_filter_bounds",),
        wire_steps=(
            {
                "kind": "sedp_rxo_reader",
                "time_based_filter_sec": -1,
                "time_based_filter_frac": 0xFFFFFFFF,
                "latency_budget_sec": -1,
                "measure_out_sec": 0.35,
            },
        ),
    ),
    "b3_rxo_best_effort_writer_vs_reliable_sub_reject": S2OperatorSpec(
        operator_id="b3_rxo_best_effort_writer_vs_reliable_sub_reject",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.cross_rmw_qos_compatibility_and_late_join_interop",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "reliability_kind": 1,  # BEST_EFFORT offered < RELIABLE requested
                "sample_text": "BE_TO_REL_BYPASS",
                "sleep_after": 0.25,
            },
        ),
        oracle_expectations={
            "forbidden_rx_tags": ["BE_TO_REL_BYPASS"],
            "expect_sub_incompat_qos": True,
        },
    ),
    # =========================================================================
    # Pillar 2 (S2.B3): History x ResourceLimits Consistency & Retention Window
    # =========================================================================
    "b3_xml_inconsistent_depth_exceeds_max_samples": S2OperatorSpec(
        operator_id="b3_xml_inconsistent_depth_exceeds_max_samples",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=(
            "S2.B3.history_and_resource_limits_consistency_guard",
            "S2.B3.xml_qos_profile_default_and_topic_override_merge",
        ),
        qos_mode="xml_resource_limits_and_ownership",
        peer_config={"xml_submode": "inconsistent_depth_vs_max_samples"},
        oracle_expectations={"check_xml_inconsistent_resource_limits": True},
    ),
    "b3_wire_inconsistent_history_depth_gt_resource_limits": S2OperatorSpec(
        operator_id="b3_wire_inconsistent_history_depth_gt_resource_limits",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.history_and_resource_limits_consistency_guard",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "durability_kind": 1,
                "history": {"kind": 0, "depth": 500},
                "resource_limits": {"max_samples": 2, "max_instances": 1, "max_samples_per_instance": 1},
                "include_durability_service": {
                    "history_kind": 0,
                    "history_depth": 500,
                    "max_samples": 2,
                    "max_instances": 1,
                    "max_samples_per_instance": 1,
                },
                "sample_text": "WIRE_INCONS_RL",
                "sleep_after": 0.2,
            },
        ),
    ),
    "b3_keep_last_depth5_sliding_window_burst": S2OperatorSpec(
        operator_id="b3_keep_last_depth5_sliding_window_burst",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.keep_last_vs_max_samples_retention_window",),
        qos_mode="history_retention_and_late_joiner",
        peer_config={"submode": "transient_local_late_joiner", "depth": 5, "publish_total": 18},
        oracle_expectations={"expect_exact_tl_tail": True},
    ),
    "b3_keep_last_depth1_rapid_overwrite_retention": S2OperatorSpec(
        operator_id="b3_keep_last_depth1_rapid_overwrite_retention",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.keep_last_vs_max_samples_retention_window",),
        qos_mode="history_retention_and_late_joiner",
        peer_config={"submode": "transient_local_late_joiner", "depth": 1, "publish_total": 20},
        oracle_expectations={"expect_exact_tl_tail": True},
    ),
    "b3_keep_all_reliable_saturation_drain_recovery": S2OperatorSpec(
        operator_id="b3_keep_all_reliable_saturation_drain_recovery",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.keep_all_resource_limit_saturation_recovery",),
        qos_mode="history_retention_and_late_joiner",
        peer_config={"submode": "keep_all_saturation_drain", "depth": 10, "publish_total": 28},
        oracle_expectations={"expect_keep_all_drain_ok": True},
    ),
    "b3_transient_local_durability_service_late_joiner": S2OperatorSpec(
        operator_id="b3_transient_local_durability_service_late_joiner",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.transient_local_durability_late_joiner_depth",),
        qos_mode="history_retention_and_late_joiner",
        peer_config={"submode": "transient_local_late_joiner", "depth": 8, "publish_total": 24},
        oracle_expectations={"expect_exact_tl_tail": True},
    ),
    "b3_cross_rmw_transient_local_late_joiner_depth5": S2OperatorSpec(
        operator_id="b3_cross_rmw_transient_local_late_joiner_depth5",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=(
            "S2.B3.cross_rmw_qos_compatibility_and_late_join_interop",
            "S2.B3.transient_local_durability_late_joiner_depth",
        ),
        qos_mode="history_retention_and_late_joiner",
        cross_rmw_peer=True,
        peer_config={"submode": "cross_rmw_transient_local", "depth": 5, "publish_total": 16},
        oracle_expectations={"expect_exact_tl_tail": True},
    ),
    # =========================================================================
    # Pillar 3 & 4 (S2.B3 & S2.B4): >100 CFT Parameters, Malformed PIDs & Keyed Flood
    # =========================================================================
    "b3_cft_api_99_100_105_param_resource_bounds": S2OperatorSpec(
        operator_id="b3_cft_api_99_100_105_param_resource_bounds",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.cft_expression_parameter_count_resource_limit",),
        qos_mode="cft_parameter_resource_bounds",
        peer_config={"param_counts": [99, 100, 105], "test_dynamic_set": True},
        oracle_expectations={"expect_cft_param_bounds": True},
    ),
    "b3_cft_wire_105_expression_parameters_sedp": S2OperatorSpec(
        operator_id="b3_cft_wire_105_expression_parameters_sedp",
        family="S2.B3",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B3.cft_expression_parameter_count_resource_limit",),
        wire_steps=(
            {
                "kind": "sedp_rxo_reader",
                "cft_param_count": 105,
                "cft_expr": "data = %0 OR data = %104",
                "measure_out_sec": 0.45,
            },
        ),
    ),
    "b3_sedp_truncated_history_and_resource_limits_pids": S2OperatorSpec(
        operator_id="b3_sedp_truncated_history_and_resource_limits_pids",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=("S2.B3.sedp_malformed_qos_pid_length_and_enum_domain",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "ownership_kind": 77,
                "history": {"kind": 99, "depth": -5, "truncate_to": 4},
                "resource_limits": {"max_samples": -99, "max_instances": 0, "max_samples_per_instance": -1, "truncate_to": 4},
                "presentation": {"scope": 88, "coherent": True, "ordered": True},
                "sample_text": "MALFORMED_QOS_PID_SAMPLE",
                "sleep_after": 0.2,
            },
        ),
    ),
    "b3_sedp_partition_declared_count_overflow": S2OperatorSpec(
        operator_id="b3_sedp_partition_declared_count_overflow",
        family="S2.B3",
        target_id=QOS_COMPATIBILITY_OWNERSHIP_TARGET,
        capabilities=(
            "S2.B3.sedp_malformed_qos_pid_length_and_enum_domain",
            "S2.B3.rxo_partition_wildcard_fnmatch_isolation",
        ),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "partitions": ["overflow_p"],
                "partition_count_override": 0x7FFFFFFF,
                "send_sample": False,
                "sleep_after": 0.2,
            },
        ),
    ),
    "b4_wire_2048_unique_key_hash_instance_flood": S2OperatorSpec(
        operator_id="b4_wire_2048_unique_key_hash_instance_flood",
        family="S2.B4",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B4.wire_keyed_instance_flood_max_instances_bound",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "key_flood_count": 2048,
                "dispose_every": 16,
                "sleep_after": 0.25,
            },
        ),
        target_overrides={"duration_sec": 2.75},
    ),
    "b4_xml_max_instances_16_bounded_key_flood": S2OperatorSpec(
        operator_id="b4_xml_max_instances_16_bounded_key_flood",
        family="S2.B4",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=(
            "S2.B4.wire_keyed_instance_flood_max_instances_bound",
            "S2.B3.xml_qos_profile_default_and_topic_override_merge",
        ),
        qos_mode="xml_resource_limits_and_ownership",
        peer_config={"xml_submode": "max_instances_16_key_flood"},
    ),
    "b4_writer_with_key_0x02_vs_nokey_subscriber_guard": S2OperatorSpec(
        operator_id="b4_writer_with_key_0x02_vs_nokey_subscriber_guard",
        family="S2.B4",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B4.keyed_vs_nokey_entity_kind_mismatch_guard",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "writer_entity_kind": 0x02,  # WRITER_WITH_KEY vs NO_KEY subscription
                "key_only_flag": True,
                "sample_text": "WITH_KEY_MISMATCH_SAMPLE",
                "sleep_after": 0.15,
            },
            {
                "kind": "sedp_rxo_reader",
                "reader_entity_kind": 0x07,  # READER_WITH_KEY vs NO_KEY publisher
                "measure_out_sec": 0.35,
            },
        ),
    ),
    "b4_extreme_wire_resource_limits_0x7fffffff_oom_guard": S2OperatorSpec(
        operator_id="b4_extreme_wire_resource_limits_0x7fffffff_oom_guard",
        family="S2.B4",
        target_id=QOS_HISTORY_RESOURCE_INSTANCE_TARGET,
        capabilities=("S2.B4.extreme_qos_depth_allocation_oom_guard",),
        wire_steps=(
            {
                "kind": "sedp_rxo_writer",
                "history": {"kind": 1, "depth": 0x7FFFFFFF},
                "resource_limits": {
                    "max_samples": 0x7FFFFFFF,
                    "max_instances": 0x7FFFFFFF,
                    "max_samples_per_instance": 0x7FFFFFFF,
                },
                "include_durability_service": {
                    "history_kind": 1,
                    "history_depth": 0x7FFFFFFF,
                    "max_samples": 0x7FFFFFFF,
                    "max_instances": 0x7FFFFFFF,
                    "max_samples_per_instance": 0x7FFFFFFF,
                },
                "sample_text": "EXTREME_RL_OOM_CHECK",
                "sleep_after": 0.2,
            },
        ),
    ),
}


def get_s2_operator(operator_id: str) -> S2OperatorSpec:
    if operator_id not in S2_OPERATORS:
        raise KeyError(f"unknown S2 operator: {operator_id}")
    return S2_OPERATORS[operator_id]


def generate_s2_evolved_case(
    rng: random.Random,
    *,
    case_index: int,
    rmws: list[str],
    seed_pool: list[dict[str, Any]] | None = None,
    chosen_op_ids: Sequence[str] | None = None,
    rmw_override: str | None = None,
) -> dict[str, Any]:
    """Synthesize a conflict-free Depth-2/3 compositional S2 QoS/ResourceLimits/Keyed-Instance sequence."""
    rmw = str(rmw_override) if rmw_override else rng.choice(rmws)
    other_rmws = [r for r in rmws if r != rmw] or [rmw]
    wire_ops = [op for op in S2_OPERATORS.values() if op.qos_mode == "standard_sedp_rxo_and_key_flood"]
    mode_ops = [op for op in S2_OPERATORS.values() if op.qos_mode != "standard_sedp_rxo_and_key_flood"]

    # Deterministic BFS frontier override when chosen_op_ids is provided
    if chosen_op_ids:
        bfs_ops = [S2_OPERATORS[oid] for oid in chosen_op_ids if oid in S2_OPERATORS]
        bfs_wire = [op for op in bfs_ops if op.qos_mode == "standard_sedp_rxo_and_key_flood"]
        if len(bfs_wire) >= 2:
            chosen = bfs_wire[:3]
        elif bfs_ops and bfs_ops[0].qos_mode != "standard_sedp_rxo_and_key_flood":
            base_m = bfs_ops[0]
            p_cfg = dict(base_m.peer_config)
            peer_rmw = other_rmws[0] if base_m.cross_rmw_peer else rmw
            chain_lbl = "+".join(op.operator_id for op in bfs_ops)
            if base_m.qos_mode == "history_retention_and_late_joiner" and p_cfg.get("submode") in (
                "transient_local_late_joiner",
                "cross_rmw_transient_local",
            ):
                new_depth = [2, 3, 6, 10][case_index % 4]
                new_tot = new_depth + [7, 12, 18][case_index % 3]
                p_cfg["depth"] = new_depth
                p_cfg["publish_total"] = new_tot
            return {
                "case_index": case_index,
                "depth": len(bfs_ops),
                "operator_id": base_m.operator_id,
                "operator_chain": chain_lbl,
                "family": base_m.family,
                "capabilities": list(dict.fromkeys(c for op in bfs_ops for c in op.capabilities)),
                "target_id": base_m.target_id,
                "rmw": rmw,
                "peer_rmw": peer_rmw,
                "qos_mode": base_m.qos_mode,
                "wire_steps": [],
                "peer_config": p_cfg,
                "target_overrides": dict(base_m.target_overrides),
                "oracle_expectations": dict(base_m.oracle_expectations),
                "seed": case_index,
            }
        else:
            chosen = bfs_wire + [op for op in wire_ops if op not in bfs_wire][: max(0, 2 - len(bfs_wire))]
    elif mode_ops and rng.random() < 0.25:
        base_m = rng.choice(mode_ops)
        p_cfg = dict(base_m.peer_config)
        peer_rmw = rng.choice(other_rmws) if base_m.cross_rmw_peer else rmw
        chain_lbl = f"{base_m.operator_id}+evolved"
        if base_m.qos_mode == "history_retention_and_late_joiner" and p_cfg.get("submode") in (
            "transient_local_late_joiner",
            "cross_rmw_transient_local",
        ):
            new_depth = rng.choice([2, 3, 6, 10])
            new_tot = new_depth + rng.choice([7, 12, 18])
            p_cfg["depth"] = new_depth
            p_cfg["publish_total"] = new_tot
            chain_lbl = f"{base_m.operator_id}+d{new_depth}_n{new_tot}"
        return {
            "case_index": case_index,
            "depth": 2,
            "operator_id": base_m.operator_id,
            "operator_chain": chain_lbl,
            "family": base_m.family,
            "capabilities": list(base_m.capabilities),
            "target_id": base_m.target_id,
            "rmw": rmw,
            "peer_rmw": peer_rmw,
            "qos_mode": base_m.qos_mode,
            "wire_steps": [],
            "peer_config": p_cfg,
            "target_overrides": dict(base_m.target_overrides),
            "oracle_expectations": dict(base_m.oracle_expectations),
            "seed": case_index,
        }

    if not chosen_op_ids:
        depth = 2 if rng.random() < 0.65 else 3
        if seed_pool and rng.random() < 0.55:
            fav_id = rng.choice(seed_pool).get("operator_id", "")
            fav_op = S2_OPERATORS.get(fav_id)
            if fav_op is not None and fav_op.qos_mode == "standard_sedp_rxo_and_key_flood":
                others = [op for op in wire_ops if op.operator_id != fav_op.operator_id]
                chosen = [fav_op] + rng.sample(others, k=min(depth - 1, len(others)))
            else:
                chosen = rng.sample(wire_ops, k=min(depth, len(wire_ops)))
        else:
            chosen = rng.sample(wire_ops, k=min(depth, len(wire_ops)))

    combined_wire: list[dict[str, Any]] = []
    combined_over: dict[str, Any] = {}
    combined_exp: dict[str, Any] = {}
    forbidden_tags: list[str] = []
    caps: list[str] = []
    reader_step_count = 0

    for op in chosen:
        for c in op.capabilities:
            if c not in caps:
                caps.append(c)
        for st in op.wire_steps:
            st_c = dict(st)
            if st_c.get("kind") == "sedp_rxo_reader":
                reader_step_count += 1
                st_c["measure_out_sec"] = 0.38
            if int(st_c.get("key_flood_count", 0)) > 1024:
                st_c["key_flood_count"] = 1024
            combined_wire.append(st_c)
        combined_over.update(dict(op.target_overrides))
        op_exp = dict(op.oracle_expectations)
        for ft in op_exp.get("forbidden_rx_tags") or []:
            if ft not in forbidden_tags:
                forbidden_tags.append(ft)
        for k, v in op_exp.items():
            if k != "forbidden_rx_tags":
                combined_exp[k] = v

    if forbidden_tags:
        combined_exp["forbidden_rx_tags"] = forbidden_tags
    # Prevent cross-step expectation collisions on shared test_sub / sk_rxo socket
    if combined_exp.get("expect_sub_incompat_qos") or len(chosen) > 1:
        combined_exp.pop("expect_partition_no_incompat_qos", None)
    if reader_step_count > 1:
        combined_exp.pop("expect_reader_rxo_rejected", None)

    combined_over["duration_sec"] = round(min(3.6, 2.45 + 0.35 * len(chosen)), 2)
    return {
        "case_index": case_index,
        "depth": len(chosen),
        "operator_id": chosen[0].operator_id,
        "operator_chain": "+".join(op.operator_id for op in chosen),
        "family": chosen[0].family,
        "capabilities": caps,
        "target_id": chosen[0].target_id,
        "rmw": rmw,
        "peer_rmw": rmw,
        "qos_mode": "standard_sedp_rxo_and_key_flood",
        "wire_steps": combined_wire,
        "peer_config": {},
        "target_overrides": combined_over,
        "oracle_expectations": combined_exp,
        "seed": case_index,
    }


class S2MutationProvider:
    """Compiles an S2 Scenario into isolated sandbox topic names and QoS/ResourceLimits stimulus specs."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(scenario.parameters or {})
        prefix = str(params.get("prefix") or "/r2f_s2")
        op_id = str(params.get("operator_id") or "b3_rxo_ownership_exclusive_vs_shared_reject")
        op = S2_OPERATORS.get(op_id)

        qos_mode = str(params.get("qos_mode") or (op.qos_mode if op else "standard_sedp_rxo_and_key_flood"))
        wire_steps = list(params.get("wire_steps") if "wire_steps" in params else (op.wire_steps if op else ()))
        peer_cfg = dict(params.get("peer_config") if "peer_config" in params else (op.peer_config if op else {}))
        t_over = dict(params.get("target_overrides") if "target_overrides" in params else (op.target_overrides if op else {}))
        expectations = dict(
            params.get("oracle_expectations")
            if "oracle_expectations" in params
            else (op.oracle_expectations if op else {})
        )

        return {
            "operator_id": op_id,
            "operator_chain": str(params.get("operator_chain") or op_id),
            "family": str(params.get("family") or (op.family if op else "S2.B3")),
            "capabilities": list(params.get("capabilities") or (op.capabilities if op else ())),
            "peer_rmw": str(params.get("peer_rmw") or scenario.rmw),
            "base_topic": f"{prefix}/base",
            "test_topic": f"{prefix}/qos_test",
            "out_topic": f"{prefix}/qos_out",
            "mutation_spec": {
                "qos_mode": qos_mode,
                "wire_steps": [dict(s) for s in wire_steps],
                "peer_config": peer_cfg,
                "target_overrides": t_over,
            },
            "oracle_expectations": expectations,
        }
