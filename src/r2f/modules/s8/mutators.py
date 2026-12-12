"""Pure external blackbox Depth-1 operators and Depth-2+ compositional evolution for S8."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
from typing import Any, Mapping

from .targets import (
    LIFECYCLE_ENTITY_CALLBACK_TARGET,
    LIFECYCLE_SERVICE_ACTION_TARGET,
)


@dataclass(frozen=True)
class S8OperatorSpec:
    operator_id: str
    family: str
    target_id: str
    executor_mode: str
    capabilities: tuple[str, ...]
    steps: tuple[dict[str, Any], ...]
    reliability: str = "reliable"
    durability: str = "volatile"
    deadline_ms: int = 0
    liveliness_lease_ms: int = 0
    liveliness: str = "automatic"
    raw_take_info: bool = False
    service_introspection: bool = False
    initial_cft_expression: str | None = None
    filter_mutation_mode: str = "oversized_sql"
    extra_config: Mapping[str, Any] = field(default_factory=dict)


_OPERATOR_LIST: tuple[S8OperatorSpec, ...] = (
    # --- S8.B1: Entity lifecycle transitions & inflight traffic during cleanup/recreate ---
    S8OperatorSpec(
        operator_id="b1_lifecycle_transition_churn_single",
        family="S8.B1",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        capabilities=("S8.B1.lifecycle_transition_churn",),
        steps=({"kind": "lifecycle_churn", "rounds": 6, "toggle_qos": False},),
    ),
    S8OperatorSpec(
        operator_id="b1_inflight_cleanup_qos_recreate_single",
        family="S8.B1",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        capabilities=("S8.B1.inflight_traffic_during_cleanup_recreate",),
        steps=({"kind": "inflight_pub_during_cleanup", "rounds": 7, "toggle_qos": True},),
    ),
    S8OperatorSpec(
        operator_id="b1_inflight_cleanup_recreate_events",
        family="S8.B1",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="events_executor",
        capabilities=(
            "S8.B1.lifecycle_transition_churn",
            "S8.B1.inflight_traffic_during_cleanup_recreate",
            "S8.B2.events_executor_queue_dispatch",
        ),
        steps=({"kind": "inflight_pub_during_cleanup", "rounds": 6, "toggle_qos": False},),
    ),
    # --- S8.B2: Listener & status callbacks, count conservation & executor dispatch ---
    S8OperatorSpec(
        operator_id="b2_multi_peer_matched_conservation",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        capabilities=(
            "S8.B2.peer_churn_matched_count_conservation",
            "S8.B2.single_threaded_executor_callback_ordering",
        ),
        steps=({"kind": "multi_peer_join_leave", "peer_count": 4, "waves": 2, "hold_sec": 0.22},),
    ),
    S8OperatorSpec(
        operator_id="b2_wire_spdp_only_dispose_matched",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        capabilities=("S8.B2.peer_churn_matched_count_conservation",),
        steps=({"kind": "wire_spdp_only_dispose_match"},),
    ),
    S8OperatorSpec(
        operator_id="b2_incompat_qos_and_type_burst_single",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        durability="transient_local",
        capabilities=(
            "S8.B2.incompatible_qos_and_type_event_storm",
            "S8.B2.single_threaded_executor_callback_ordering",
        ),
        steps=({"kind": "incompatible_qos_and_type_burst", "count": 4},),
    ),
    S8OperatorSpec(
        operator_id="b2_incompat_qos_type_lifecycle_events",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="events_executor",
        durability="transient_local",
        capabilities=(
            "S8.B2.incompatible_qos_and_type_event_storm",
            "S8.B2.events_executor_queue_dispatch",
        ),
        steps=(
            {"kind": "incompatible_qos_and_type_burst", "count": 3},
            {"kind": "lifecycle_churn", "rounds": 4, "toggle_qos": False},
        ),
    ),
    S8OperatorSpec(
        operator_id="b2_deadline_liveliness_msglost_race",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        reliability="best_effort",
        deadline_ms=110,
        liveliness_lease_ms=140,
        liveliness="manual_by_topic",
        capabilities=("S8.B2.deadline_liveliness_msglost_event_race",),
        steps=({"kind": "deadline_liveliness_msglost_race", "stall_sec": 0.36},),
    ),
    S8OperatorSpec(
        operator_id="b2_wire_msglost_sn_wrap_best_effort",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        reliability="best_effort",
        capabilities=("S8.B2.deadline_liveliness_msglost_event_race",),
        steps=({"kind": "wire_msglost_sn_wrap"},),
    ),
    S8OperatorSpec(
        operator_id="b2_multithreaded_reentrant_churn",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="multi_threaded",
        capabilities=(
            "S8.B2.multithreaded_executor_reentrant_dispatch",
            "S8.B2.peer_churn_matched_count_conservation",
        ),
        steps=(
            {"kind": "multi_peer_join_leave", "peer_count": 3, "waves": 2, "hold_sec": 0.18},
            {"kind": "inflight_pub_during_cleanup", "rounds": 5, "toggle_qos": True},
        ),
    ),
    S8OperatorSpec(
        operator_id="b2_events_executor_steady_burst",
        family="S8.B2",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="events_executor",
        capabilities=(
            "S8.B2.events_executor_queue_dispatch",
            "S8.B2.peer_churn_matched_count_conservation",
        ),
        steps=({"kind": "multi_peer_join_leave", "peer_count": 3, "waves": 2, "hold_sec": 0.2},),
    ),
    # --- S8.B3: WaitSet & EventHandle wake bursts & cleanup concurrency ---
    S8OperatorSpec(
        operator_id="b3_waitset_multi_entity_wake_storm",
        family="S8.B3",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="waitset_loop",
        capabilities=("S8.B3.waitset_multi_entity_wake_storm",),
        steps=({"kind": "waitset_wake_and_cleanup_race", "rounds": 12, "with_cleanup": False},),
    ),
    S8OperatorSpec(
        operator_id="b3_waitset_cleanup_race_on_trigger",
        family="S8.B3",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="waitset_loop",
        capabilities=(
            "S8.B3.waitset_cleanup_race_on_remote_trigger",
            "S8.B3.waitset_multi_entity_wake_storm",
        ),
        steps=({"kind": "waitset_wake_and_cleanup_race", "rounds": 10, "with_cleanup": True},),
    ),
    # --- S8.B4: SampleInfo wire INFO_TS, Action races, Service introspection drop & filter hygiene ---
    S8OperatorSpec(
        operator_id="b4_wire_info_ts_edge_timestamps",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="waitset_loop",
        reliability="best_effort",
        raw_take_info=True,
        capabilities=("S8.B4.wire_edge_timestamp_sample_info",),
        steps=({"kind": "wire_edge_info_ts"},),
    ),
    S8OperatorSpec(
        operator_id="b4_wire_info_ts_time_infinite_2038",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="waitset_loop",
        reliability="reliable",
        raw_take_info=True,
        capabilities=("S8.B4.wire_edge_timestamp_sample_info",),
        steps=(
            {
                "kind": "wire_edge_info_ts",
                "ts_modes": ["zero", "time_infinite_2038_ff", "year_2038_half", "uint32_fe_ff"],
            },
        ),
    ),
    S8OperatorSpec(
        operator_id="b4_action_duplicate_goal_uuid_single",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="single_threaded",
        capabilities=("S8.B4.action_goal_cancel_result_race",),
        steps=({"kind": "action_duplicate_goal_uuid", "copies": 2, "uuid_byte": 42},),
    ),
    S8OperatorSpec(
        operator_id="b4_action_duplicate_goal_uuid_multi",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="multi_threaded",
        capabilities=("S8.B4.action_goal_cancel_result_race",),
        steps=({"kind": "action_duplicate_goal_uuid", "copies": 3, "uuid_byte": 77},),
    ),
    S8OperatorSpec(
        operator_id="b4_action_send_cancel_result_storm",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="multi_threaded",
        capabilities=("S8.B4.action_goal_cancel_result_race",),
        steps=({"kind": "action_send_cancel_result_race", "burst": 10},),
    ),
    S8OperatorSpec(
        operator_id="b4_service_introspection_abrupt_drop",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="single_threaded",
        service_introspection=True,
        capabilities=("S8.B4.service_flood_abrupt_client_drop",),
        steps=({"kind": "service_introspection_abrupt_drop", "burst": 16},),
    ),
    S8OperatorSpec(
        operator_id="b4_external_filter_oversized_sql_race",
        family="S8.B4",
        target_id=LIFECYCLE_SERVICE_ACTION_TARGET,
        executor_mode="single_threaded",
        initial_cft_expression="data = %0",
        filter_mutation_mode="oversized_sql",
        capabilities=("S8.B4.external_filter_reconfig_hygiene",),
        steps=({"kind": "external_filter_reconfig_race", "rounds": 6},),
    ),
    # --- S8.B5: Multi-peer discovery+data cleanup UAF & balanced churn FD/memory hygiene ---
    S8OperatorSpec(
        operator_id="b5_discovery_data_cleanup_uaf_churn",
        family="S8.B5",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="multi_threaded",
        capabilities=("S8.B5.multi_peer_discovery_data_cleanup_uaf",),
        steps=({"kind": "discovery_data_cleanup_microchurn", "rounds": 7},),
    ),
    S8OperatorSpec(
        operator_id="b5_balanced_churn_fd_memory_hygiene",
        family="S8.B5",
        target_id=LIFECYCLE_ENTITY_CALLBACK_TARGET,
        executor_mode="single_threaded",
        capabilities=("S8.B5.balanced_churn_fd_memory_hygiene",),
        steps=({"kind": "balanced_multi_round_hygiene", "rounds": 6},),
    ),
)

S8_OPERATORS: dict[str, S8OperatorSpec] = {op.operator_id: op for op in _OPERATOR_LIST}


def get_s8_operator(operator_id: str) -> S8OperatorSpec:
    if operator_id not in S8_OPERATORS:
        raise KeyError(f"unknown S8 operator_id: {operator_id}")
    return S8_OPERATORS[operator_id]


def generate_s8_evolved_case(
    rng: random.Random,
    *,
    evolution_index: int,
    rmws: list[str],
    seed: int = 0,
    chosen_op_ids: Sequence[str] | None = None,
    rmw_override: str | None = None,
) -> dict[str, Any]:
    """Synthesize a Depth-2 or Depth-3 compositional external stimulus sequence."""
    all_ops = list(_OPERATOR_LIST)
    if chosen_op_ids:
        chosen = [S8_OPERATORS[oid] for oid in chosen_op_ids if oid in S8_OPERATORS][:3]
        if len(chosen) < 2:
            for op in all_ops:
                if op not in chosen:
                    chosen.append(op)
                if len(chosen) >= 2:
                    break
        depth = len(chosen)
    else:
        depth = 2 if (evolution_index % 3 != 2) else 3
        chosen = rng.sample(all_ops, k=min(depth, len(all_ops)))

    combined_steps: list[dict[str, Any]] = []
    combined_caps: list[str] = []
    has_action_step = False
    raw_take_needed = False
    service_introspection = False
    init_cft = None
    filter_mode = rng.choice(["oversized_sql", "syntax_invalid", "too_many_params"])

    for op in chosen:
        for st in op.steps:
            combined_steps.append(dict(st))
            if str(st.get("kind", "")).startswith("action_"):
                has_action_step = True
            if st.get("kind") == "wire_edge_info_ts":
                raw_take_needed = True
        for cap in op.capabilities:
            if cap not in combined_caps:
                combined_caps.append(cap)
        if op.service_introspection:
            service_introspection = True
        if op.initial_cft_expression and init_cft is None:
            init_cft = op.initial_cft_expression

    # Avoid pairing raw WaitSet take loop with ActionServer steps (WaitSet polls sub + 3 services only)
    if has_action_step and raw_take_needed:
        combined_steps = [s for s in combined_steps if s.get("kind") != "wire_edge_info_ts"]
        raw_take_needed = False

    if raw_take_needed:
        exec_mode = "waitset_loop"
    elif has_action_step:
        exec_mode = rng.choice(["single_threaded", "multi_threaded", "events_executor"])
    else:
        exec_mode = rng.choice(["single_threaded", "multi_threaded", "events_executor", "waitset_loop"])

    rmw = str(rmw_override) if rmw_override else rmws[evolution_index % len(rmws)]
    primary = chosen[0]
    chain = "+".join(op.operator_id for op in chosen)

    return {
        "depth": depth,
        "operator_id": primary.operator_id,
        "operator_chain": chain,
        "family": primary.family,
        "capabilities": combined_caps,
        "target_id": primary.target_id,
        "rmw": rmw,
        "executor_mode": exec_mode,
        "reliability": primary.reliability,
        "durability": primary.durability,
        "deadline_ms": primary.deadline_ms,
        "liveliness_lease_ms": primary.liveliness_lease_ms,
        "liveliness": primary.liveliness,
        "raw_take_info": raw_take_needed,
        "service_introspection": service_introspection,
        "initial_cft_expression": init_cft,
        "filter_mutation_mode": filter_mode,
        "steps": combined_steps,
        "seed": seed,
    }


class S8MutationProvider:
    """Materializes a Scenario into an executable external stimulus specification for RclLifecycleCarrier."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(scenario.parameters)
        op = get_s8_operator(params["operator_id"])
        nonce = str(params.get("nonce") or "s8_default")
        prefix = str(params.get("prefix") or f"/r2f_s8_{nonce}")
        steps = list(params.get("steps") or [dict(s) for s in op.steps])

        return {
            "operator_id": op.operator_id,
            "operator_chain": str(params.get("operator_chain") or op.operator_id),
            "family": str(params.get("family") or op.family),
            "capabilities": list(params.get("capabilities") or op.capabilities),
            "nonce": nonce,
            "prefix": prefix,
            "executor_mode": str(params.get("executor_mode") or op.executor_mode),
            "reliability": str(params.get("reliability") or op.reliability),
            "durability": str(params.get("durability") or op.durability),
            "deadline_ms": int(params.get("deadline_ms", op.deadline_ms)),
            "liveliness_lease_ms": int(params.get("liveliness_lease_ms", op.liveliness_lease_ms)),
            "liveliness": str(params.get("liveliness") or op.liveliness),
            "raw_take_info": bool(params.get("raw_take_info", op.raw_take_info)),
            "service_introspection": bool(params.get("service_introspection", op.service_introspection)),
            "initial_cft_expression": params.get("initial_cft_expression", op.initial_cft_expression),
            "filter_mutation_mode": str(params.get("filter_mutation_mode") or op.filter_mutation_mode),
            "steps": steps,
        }
