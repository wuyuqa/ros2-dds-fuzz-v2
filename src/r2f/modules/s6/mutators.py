"""Taxonomy-grounded S6 transport/locator/SHM/reconnection/isolation operators and compositional evolution."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
from typing import Any, Mapping

from .targets import TRANSPORT_LOCATOR_SHM_TARGET, TRANSPORT_RECONNECT_ISOLATION_TARGET


@dataclass(frozen=True)
class S6OperatorSpec:
    operator_id: str
    family: str
    target_id: str
    capabilities: tuple[str, ...]
    transport_mode: str = "standard_wire_and_shm"
    wire_steps: tuple[dict[str, Any], ...] = ()
    peer_config: Mapping[str, Any] = field(default_factory=dict)
    target_overrides: Mapping[str, Any] = field(default_factory=dict)
    oracle_expectations: Mapping[str, Any] = field(default_factory=dict)


S6_OPERATORS: dict[str, S6OperatorSpec] = {
    # =========================================================================
    # S6.B1: Locator selection, addressing bounds, self-reflection & fallback
    # =========================================================================
    "b1_spdp_invalid_locator_kinds_and_port0": S6OperatorSpec(
        operator_id="b1_spdp_invalid_locator_kinds_and_port0",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B1.unicast_multicast_locator_kind_and_port_bounds",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 1,
                "meta_locators": [{"type": "invalid_kinds_and_port0"}, {"type": "valid_meta"}],
                "user_locators": [{"type": "invalid_kinds_and_port0"}, {"type": "valid_port_a"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 1,
                "locators": [{"type": "invalid_kinds_and_port0"}, {"type": "valid_port_a"}],
                "sleep_after": 0.25,
            },
        ),
    ),
    "b1_sedp_oversized_36_locator_list": S6OperatorSpec(
        operator_id="b1_sedp_oversized_36_locator_list",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B1.unicast_multicast_locator_kind_and_port_bounds",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 2,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "oversized_36_locators"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 2,
                "locators": [{"type": "oversized_36_locators"}, {"type": "valid_port_a"}],
                "sleep_after": 0.25,
            },
        ),
    ),
    "b1_multicast_wildcard_and_bcast_locator_bounds": S6OperatorSpec(
        operator_id="b1_multicast_wildcard_and_bcast_locator_bounds",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B1.unicast_multicast_locator_kind_and_port_bounds",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 3,
                "include_multicast_fuzz": True,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "valid_port_a"}],
                "sleep_after": 0.25,
            },
        ),
    ),
    "b1_self_referential_meta_locator_reflection": S6OperatorSpec(
        operator_id="b1_self_referential_meta_locator_reflection",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B1.self_referential_locator_reflection_guard",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 4,
                "meta_locators": [{"type": "self_target_meta"}],
                "user_locators": [{"type": "self_target_user"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 4,
                "locators": [{"type": "self_target_meta"}, {"type": "self_target_user"}],
                "sleep_after": 0.15,
            },
        ),
        peer_config={"measure_reflection_window": True},
        oracle_expectations={"check_reflection_storm": True},
    ),
    "b1_self_referential_user_locator_reflection": S6OperatorSpec(
        operator_id="b1_self_referential_user_locator_reflection",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B1.self_referential_locator_reflection_guard",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 5,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "self_target_user"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 5,
                "locators": [{"type": "self_target_user"}],
                "sleep_after": 0.15,
            },
        ),
        peer_config={"measure_reflection_window": True},
        oracle_expectations={"check_reflection_storm": True},
    ),
    "b1_multi_locator_blackhole_preceding_valid_fallback": S6OperatorSpec(
        operator_id="b1_multi_locator_blackhole_preceding_valid_fallback",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B1.multi_locator_unreachable_blackhole_fallback",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 6,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "unreachable_blackhole"}, {"type": "valid_port_a"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 6,
                "locators": [{"type": "unreachable_blackhole"}, {"type": "valid_port_a"}],
                "measure_rx_sec": 0.72,
                "measure_tag": "fallback_probe",
            },
        ),
        oracle_expectations={"expect_blackhole_udp_fallback": True},
    ),
    "b1_multi_locator_closed_port_preceding_valid_fallback": S6OperatorSpec(
        operator_id="b1_multi_locator_closed_port_preceding_valid_fallback",
        family="S6.B1",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=(
            "S6.B1.multi_locator_unreachable_blackhole_fallback",
            "S6.B3.icmp_port_unreachable_and_mtu_oversized_datagram",
        ),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 7,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "closed_loopback_icmp"}, {"type": "valid_port_a"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 7,
                "locators": [{"type": "closed_loopback_icmp"}, {"type": "valid_port_a"}],
                "measure_rx_sec": 0.72,
                "measure_tag": "fallback_probe",
            },
        ),
        oracle_expectations={"expect_blackhole_udp_fallback": True},
    ),
    # =========================================================================
    # S6.B2: SHM / DataSharing reachability, stale segment & CFT path selection
    # =========================================================================
    "b2_wire_shm16_nonexistent_port_udp_fallback": S6OperatorSpec(
        operator_id="b2_wire_shm16_nonexistent_port_udp_fallback",
        family="S6.B2",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=(
            "S6.B2.wire_forged_shm_and_datasharing_locator",
            "S6.B1.multi_locator_unreachable_blackhole_fallback",
        ),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 8,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "shm16_nonexistent_port"}, {"type": "valid_port_a"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 8,
                "reader_eid_hex": "00001404",
                "locators": [{"type": "shm16_nonexistent_port"}, {"type": "valid_port_a"}],
                "measure_rx_sec": 0.75,
                "measure_tag": "shm_fallback",
            },
        ),
        oracle_expectations={"expect_shm_to_udp_fallback": True},
    ),
    "b2_wire_shm16_self_port_and_huge_datasharing": S6OperatorSpec(
        operator_id="b2_wire_shm16_self_port_and_huge_datasharing",
        family="S6.B2",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B2.wire_forged_shm_and_datasharing_locator",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 9,
                "meta_locators": [{"type": "shm16_self_port"}, {"type": "valid_meta"}],
                "user_locators": [{"type": "shm16_self_port"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 9,
                "locators": [{"type": "shm16_self_port"}],
                "datasharing_mode": "huge_domain_count",
                "sleep_after": 0.25,
            },
        ),
    ),
    "b2_wire_datasharing_nul_dir_traversal": S6OperatorSpec(
        operator_id="b2_wire_datasharing_nul_dir_traversal",
        family="S6.B2",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B2.wire_forged_shm_and_datasharing_locator",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 10,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "valid_port_a"}],
            },
            {
                "kind": "sedp_writer_and_multihome_data",
                "peer_slot": 10,
                "locators": [{"type": "valid_port_a"}],
                "datasharing_mode": "traversal_shm_dir",
                "sample_tag": "DATASHARING_WIRE_SAMPLE",
                "sleep_after": 0.2,
            },
        ),
    ),
    "b2_shm_peer_abrupt_sigkill_stale_segment_recovery": S6OperatorSpec(
        operator_id="b2_shm_peer_abrupt_sigkill_stale_segment_recovery",
        family="S6.B2",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B2.shm_peer_abrupt_crash_stale_segment_recovery",),
        peer_config={"shm_abrupt_kill_burst": True, "shm_kill_rounds": 2},
        target_overrides={"duration_sec": 2.95},
    ),
    "b2_cft_mixed_default_shm_and_udp_only_path": S6OperatorSpec(
        operator_id="b2_cft_mixed_default_shm_and_udp_only_path",
        family="S6.B2",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B2.mixed_shm_udp_and_cft_path_selection",),
        peer_config={"cft_mixed_shm_udp": True},
        target_overrides={"enable_cft": True, "duration_sec": 2.7},
        oracle_expectations={"expect_cft_mixed_shm_udp": True},
    ),
    # =========================================================================
    # S6.B3: Discovery Server reconnect, veth link-flap, IPv6 dual-stack & MTU
    # =========================================================================
    "b3_ds_server_crash_restart_client_reconnect": S6OperatorSpec(
        operator_id="b3_ds_server_crash_restart_client_reconnect",
        family="S6.B3",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B3.discovery_server_restart_and_client_reconnect",),
        transport_mode="discovery_server_reconnect",
        peer_config={"ds_kill_and_restart": True, "ds_malformed_wire": False},
        target_overrides={"duration_sec": 5.3},
        oracle_expectations={"expect_ds_reconnect": True},
    ),
    "b3_ds_steady_and_malformed_server_prefix_locator": S6OperatorSpec(
        operator_id="b3_ds_steady_and_malformed_server_prefix_locator",
        family="S6.B3",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B3.discovery_server_malformed_locator_and_prefix",),
        transport_mode="discovery_server_reconnect",
        peer_config={"ds_kill_and_restart": False, "ds_malformed_wire": True},
        target_overrides={"duration_sec": 3.3},
        oracle_expectations={"expect_ds_steady": True},
    ),
    "b3_veth_nic_link_down_up_reconnection": S6OperatorSpec(
        operator_id="b3_veth_nic_link_down_up_reconnection",
        family="S6.B3",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B3.virtual_nic_link_flap_and_address_recovery",),
        transport_mode="veth_link_flap",
        target_overrides={"duration_sec": 3.7},
        oracle_expectations={"expect_veth_flap_recovery": True},
    ),
    "b3_wildcard_0000_and_ipv6_dual_stack_reader": S6OperatorSpec(
        operator_id="b3_wildcard_0000_and_ipv6_dual_stack_reader",
        family="S6.B3",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B3.wildcard_0000_and_ipv6_dual_stack_locator",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 11,
                "meta_locators": [{"type": "wildcard_and_ipv6_dual"}],
                "user_locators": [{"type": "wildcard_and_ipv6_dual"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 11,
                "locators": [{"type": "wildcard_and_ipv6_dual"}],
                "sleep_after": 0.3,
            },
        ),
    ),
    "b3_icmp_closed_port_and_oversized_65k_udp_boundary": S6OperatorSpec(
        operator_id="b3_icmp_closed_port_and_oversized_65k_udp_boundary",
        family="S6.B3",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B3.icmp_port_unreachable_and_mtu_oversized_datagram",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 12,
                "meta_locators": [{"type": "closed_loopback_icmp"}, {"type": "valid_meta"}],
                "user_locators": [{"type": "closed_loopback_icmp"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 12,
                "locators": [{"type": "closed_loopback_icmp"}],
                "sleep_after": 0.15,
            },
            {
                "kind": "oversized_mtu_datagram",
                "peer_slot": 12,
                "payload_size": 65000,
            },
        ),
    ),
    # =========================================================================
    # S6.B4: Two-netns LOCALHOST range isolation, multi-homed NIC & cross-domain
    # =========================================================================
    "b4_localhost_discovery_range_cross_netns_isolation": S6OperatorSpec(
        operator_id="b4_localhost_discovery_range_cross_netns_isolation",
        family="S6.B4",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B4.netns_multihomed_interface_and_localhost_range",),
        transport_mode="localhost_range_isolation",
        target_overrides={"duration_sec": 2.55},
        oracle_expectations={"expect_localhost_range_isolated": True},
    ),
    "b4_multihomed_dummy_veth_lo_interface_selection": S6OperatorSpec(
        operator_id="b4_multihomed_dummy_veth_lo_interface_selection",
        family="S6.B4",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B4.netns_multihomed_interface_and_localhost_range",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 13,
                "meta_locators": [{"type": "multihome_veth_dummy_lo"}],
                "user_locators": [{"type": "multihome_veth_dummy_lo"}],
            },
            {
                "kind": "sedp_writer_and_multihome_data",
                "peer_slot": 13,
                "locators": [{"type": "multihome_veth_dummy_lo"}],
                "sample_tag": "MULTIHOME_IFACE_OK",
                "sleep_after": 0.2,
            },
        ),
    ),
    "b4_cross_domain_adjacent_port_isolation": S6OperatorSpec(
        operator_id="b4_cross_domain_adjacent_port_isolation",
        family="S6.B4",
        target_id=TRANSPORT_RECONNECT_ISOLATION_TARGET,
        capabilities=("S6.B4.cross_domain_port_isolation_and_collision",),
        peer_config={"cross_domain_probe": True},
        oracle_expectations={"expect_cross_domain_isolated": True},
    ),
    # =========================================================================
    # S6.B5: Runtime SEDP port migration, INFO_SRC/INFO_REPLY & multi-home dedup
    # =========================================================================
    "b5_runtime_sedp_unicast_port_migration": S6OperatorSpec(
        operator_id="b5_runtime_sedp_unicast_port_migration",
        family="S6.B5",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B5.runtime_locator_port_migration_and_info_reply",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 14,
                "seq_num": 1,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "valid_port_a"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 14,
                "seq_num": 1,
                "reader_eid_hex": "00001804",
                "locators": [{"type": "valid_port_a"}],
                "measure_rx_sec": 0.62,
                "measure_tag": "pre_mig",
            },
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 14,
                "seq_num": 2,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "valid_port_b"}],
            },
            {
                "kind": "sedp_reader_locator_chain",
                "peer_slot": 14,
                "seq_num": 2,
                "reader_eid_hex": "00001804",
                "locators": [{"type": "valid_port_b"}],
                "measure_rx_sec": 0.72,
                "measure_tag": "post_mig",
            },
        ),
        target_overrides={"duration_sec": 3.05},
        oracle_expectations={"expect_port_migration": True},
    ),
    "b5_rtps_info_src_and_info_reply_ip4_context": S6OperatorSpec(
        operator_id="b5_rtps_info_src_and_info_reply_ip4_context",
        family="S6.B5",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B5.runtime_locator_port_migration_and_info_reply",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 15,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "valid_port_a"}],
            },
            {
                "kind": "info_src_reply_context",
                "peer_slot": 15,
                "mode": "valid_reply_ip4",
            },
            {
                "kind": "info_src_reply_context",
                "peer_slot": 15,
                "mode": "spoofed_self_info_src",
            },
        ),
    ),
    "b5_rtps_info_reply_oversized_and_truncated_bounds": S6OperatorSpec(
        operator_id="b5_rtps_info_reply_oversized_and_truncated_bounds",
        family="S6.B5",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B5.runtime_locator_port_migration_and_info_reply",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 16,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "valid_port_a"}],
            },
            {
                "kind": "info_src_reply_context",
                "peer_slot": 16,
                "mode": "oversized_info_reply_count",
            },
            {
                "kind": "info_src_reply_context",
                "peer_slot": 16,
                "mode": "truncated_info_reply",
            },
        ),
    ),
    "b5_multihome_duplicate_sn_dedup_rel_and_be": S6OperatorSpec(
        operator_id="b5_multihome_duplicate_sn_dedup_rel_and_be",
        family="S6.B5",
        target_id=TRANSPORT_LOCATOR_SHM_TARGET,
        capabilities=("S6.B5.concurrent_locator_update_and_multihome_dedup",),
        wire_steps=(
            {
                "kind": "spdp_locator_announce",
                "peer_slot": 17,
                "meta_locators": [{"type": "valid_meta"}],
                "user_locators": [{"type": "multihome_veth_dummy_lo"}],
            },
            {
                "kind": "sedp_writer_and_multihome_data",
                "peer_slot": 17,
                "seq_num": 1,
                "best_effort": False,
                "locators": [{"type": "multihome_veth_dummy_lo"}],
                "send_duplicate_across_ifaces": True,
                "sample_tag": "MH_DUP_SN1",
            },
            {
                "kind": "sedp_writer_and_multihome_data",
                "peer_slot": 17,
                "seq_num": 2,
                "best_effort": True,
                "locators": [{"type": "multihome_veth_dummy_lo"}],
                "send_duplicate_across_ifaces": True,
                "sample_tag": "MH_DUP_SN1",
            },
        ),
        oracle_expectations={"expect_multihome_dedup": True},
    ),
}


def get_s6_operator(operator_id: str) -> S6OperatorSpec:
    if operator_id not in S6_OPERATORS:
        raise KeyError(f"unknown S6 operator: {operator_id}")
    return S6_OPERATORS[operator_id]


def generate_s6_evolved_case(
    rng: random.Random,
    *,
    case_index: int,
    rmws: list[str],
    seed_pool: list[dict[str, Any]] | None = None,
    chosen_op_ids: Sequence[str] | None = None,
    rmw_override: str | None = None,
) -> dict[str, Any]:
    """Synthesize a Depth-2/3 compositional transport/locator/SHM sequence case."""
    rmw = str(rmw_override) if rmw_override else rng.choice(rmws)
    std_ops = [op for op in S6_OPERATORS.values() if op.transport_mode == "standard_wire_and_shm"]
    special_ops = [op for op in S6_OPERATORS.values() if op.transport_mode != "standard_wire_and_shm"]

    if chosen_op_ids:
        bfs_ops = [S6_OPERATORS[oid] for oid in chosen_op_ids if oid in S6_OPERATORS]
        bfs_std = [op for op in bfs_ops if op.transport_mode == "standard_wire_and_shm"]
        if len(bfs_std) >= 2:
            chosen = bfs_std[:3]
        elif bfs_ops and bfs_ops[0].transport_mode != "standard_wire_and_shm":
            base_sp = bfs_ops[0]
            peer_cfg = dict(base_sp.peer_config)
            t_over = dict(base_sp.target_overrides)
            exp = dict(base_sp.oracle_expectations)
            chain_name = "+".join(op.operator_id for op in bfs_ops)
            if base_sp.transport_mode == "discovery_server_reconnect":
                peer_cfg["ds_malformed_wire"] = True
            return {
                "case_index": case_index,
                "depth": len(bfs_ops),
                "operator_id": base_sp.operator_id,
                "operator_chain": chain_name,
                "family": base_sp.family,
                "capabilities": list(dict.fromkeys(c for op in bfs_ops for c in op.capabilities)),
                "target_id": base_sp.target_id,
                "rmw": rmw,
                "transport_mode": base_sp.transport_mode,
                "wire_steps": [],
                "peer_config": peer_cfg,
                "target_overrides": t_over,
                "oracle_expectations": exp,
                "seed": case_index,
            }
        else:
            chosen = bfs_std + [op for op in std_ops if op not in bfs_std][: max(0, 2 - len(bfs_std))]
    elif special_ops and rng.random() < 0.20:
        base_sp = rng.choice(special_ops)
        peer_cfg = dict(base_sp.peer_config)
        t_over = dict(base_sp.target_overrides)
        exp = dict(base_sp.oracle_expectations)
        chain_name = f"{base_sp.operator_id}+perturbed"
        if base_sp.transport_mode == "discovery_server_reconnect":
            peer_cfg["ds_malformed_wire"] = True
            chain_name = f"{base_sp.operator_id}+ds_malformed_wire"
        return {
            "case_index": case_index,
            "depth": 2,
            "operator_id": base_sp.operator_id,
            "operator_chain": chain_name,
            "family": base_sp.family,
            "capabilities": list(base_sp.capabilities),
            "target_id": base_sp.target_id,
            "rmw": rmw,
            "transport_mode": base_sp.transport_mode,
            "wire_steps": [dict(s) for s in base_sp.wire_steps],
            "peer_config": peer_cfg,
            "target_overrides": t_over,
            "oracle_expectations": exp,
            "seed": case_index,
        }

    if not chosen_op_ids:
        depth = 2 if rng.random() < 0.65 else 3
        if seed_pool and rng.random() < 0.55:
            fav_id = rng.choice(seed_pool).get("operator_id", "")
            fav_op = S6_OPERATORS.get(fav_id)
            if fav_op is not None and fav_op.transport_mode == "standard_wire_and_shm":
                others = [op for op in std_ops if op.operator_id != fav_op.operator_id]
                chosen = [fav_op] + rng.sample(others, k=min(depth - 1, len(others)))
            else:
                chosen = rng.sample(std_ops, k=min(depth, len(std_ops)))
        else:
            chosen = rng.sample(std_ops, k=min(depth, len(std_ops)))

    combined_wire: list[dict[str, Any]] = []
    combined_peer: dict[str, Any] = {}
    combined_over: dict[str, Any] = {}
    combined_exp: dict[str, Any] = {}
    caps: list[str] = []
    used_measure_tags: set[str] = set()
    max_dur = 2.75

    for slot_idx, op in enumerate(chosen, start=1):
        for c in op.capabilities:
            if c not in caps:
                caps.append(c)
        for st in op.wire_steps:
            st_copy = dict(st)
            st_copy["peer_slot"] = 20 + slot_idx * 4 + int(st.get("peer_slot", 1))
            mtag = st_copy.get("measure_tag")
            if mtag:
                if mtag in used_measure_tags:
                    st_copy.pop("measure_rx_sec", None)
                    st_copy.pop("measure_tag", None)
                else:
                    used_measure_tags.add(str(mtag))
                    max_dur += float(st_copy.get("measure_rx_sec", 0.0)) * 0.65
            combined_wire.append(st_copy)
        combined_peer.update(dict(op.peer_config))
        combined_over.update(dict(op.target_overrides))
        combined_exp.update(dict(op.oracle_expectations))
        if "duration_sec" in op.target_overrides:
            max_dur = max(max_dur, float(op.target_overrides["duration_sec"]) + 0.35)

    combined_over["duration_sec"] = round(min(4.6, max_dur), 2)
    chain = "+".join(op.operator_id for op in chosen)
    return {
        "case_index": case_index,
        "depth": len(chosen),
        "operator_id": chosen[0].operator_id,
        "operator_chain": chain,
        "family": chosen[0].family,
        "capabilities": caps,
        "target_id": chosen[0].target_id,
        "rmw": rmw,
        "transport_mode": "standard_wire_and_shm",
        "wire_steps": combined_wire,
        "peer_config": combined_peer,
        "target_overrides": combined_over,
        "oracle_expectations": combined_exp,
        "seed": case_index,
    }


class S6MutationProvider:
    """Compiles an S6 Scenario into isolated sandbox topic names and transport/locator stimulus specs."""

    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(scenario.parameters or {})
        prefix = str(params.get("prefix") or "/r2f_s6")
        op_id = str(params.get("operator_id") or "b1_spdp_invalid_locator_kinds_and_port0")
        op = S6_OPERATORS.get(op_id)

        transport_mode = str(params.get("transport_mode") or (op.transport_mode if op else "standard_wire_and_shm"))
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
            "family": str(params.get("family") or (op.family if op else "S6.B1")),
            "capabilities": list(params.get("capabilities") or (op.capabilities if op else ())),
            "base_topic": f"{prefix}/base",
            "rel_topic": f"{prefix}/in_rel",
            "be_topic": f"{prefix}/in_be",
            "cft_topic": f"{prefix}/in_cft",
            "out_topic": f"{prefix}/out_stream",
            "mutation_spec": {
                "transport_mode": transport_mode,
                "wire_steps": [dict(s) for s in wire_steps],
                "peer_config": peer_cfg,
                "target_overrides": t_over,
            },
            "oracle_expectations": expectations,
        }
