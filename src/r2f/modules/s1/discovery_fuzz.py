"""Unified S1_DISCOVERY_MATCHING_GRAPH SPDP/SEDP wire & ROS graph projection fuzzer.

Brings S1 to full parity with S5 & S3 on the shared r2f pipeline spine
(TaxonomyPrior -> SemanticTarget -> PreconditionReport -> Depth-1 BFS &
Depth-2+ PDP/EDP Sequence Evolution -> 7 Objective Oracles ->
UnifiedCandidateLedger + ArtifactDiet + Checkpoint + Fresh-Domain --verify Replay),
strictly scoped to DDS_three S1.B1, S1.B3, and S1.B4.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from r2f.core.interfaces import ExecutionServices
from r2f.core.bfs_frontier import FrontierBFSScheduler, allocate_domain_in_bucket
from r2f.core.pipeline import (
    ArtifactDiet,
    CandidateKey,
    PreconditionCheck,
    PreconditionReport,
    UnifiedCandidateLedger,
    make_candidate_key,
)
from r2f.core.registry import Registry
from r2f.core.scenario import compile_scenario
from r2f.core.semantic_target import MutationSlot, SemanticTarget
from r2f.core.state_machine import StateCondition, StateStep
from r2f.core.taxonomy import compute_taxonomy_coverage
from r2f.runtime.rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SEDP_SUB_READER,
    ENTITY_SEDP_SUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_BUILTIN_ENDPOINT_SET,
    PID_CONTENT_FILTER_PROPERTY,
    PID_DEFAULT_UNICAST_LOCATOR,
    PID_DURABILITY,
    PID_ENDPOINT_GUID,
    PID_ENTITY_NAME,
    PID_KEY_HASH,
    PID_METATRAFFIC_UNICAST_LOCATOR,
    PID_OWNERSHIP,
    PID_PARTICIPANT_GUID,
    PID_PARTICIPANT_LEASE_DURATION,
    PID_PROPERTY_LIST,
    PID_PROTOCOL_VERSION,
    PID_RELIABILITY,
    PID_STATUS_INFO,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    PID_USER_DATA,
    PID_VENDORID,
    RtpsBuiltinDataTemplate,
    RtpsDiscoveryCarrier,
    build_rtps_builtin_data_packet,
    cdr_string_param,
    encode_parameter_list,
)
from r2f.runtime.rtps_wire_carrier import (
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    FLAG_INLINE_QOS,
    FLAG_KEY_PRESENT,
    build_inline_qos,
)

S1_DISC_PROFILE_SCHEMA = "r2f.s1-discovery-fuzz-profile/v1"
S1_DISC_CAPSULE_SCHEMA = "r2f.s1-discovery-capsule/v1"
S1_DISC_REPLAY_SCHEMA = "r2f.s1-discovery-replay/v1"
S1_DISC_CHECKPOINT_SCHEMA = "r2f.s1-discovery-checkpoint/v1"

S1_WIRE_DISCOVERY_TARGET = "discovery.s1_spdp_sedp_conformance.fuzz_v1"
S1_GRAPH_PROJECTION_TARGET = "discovery.s1_graph_projection.fuzz_v1"
S1_DISC_EXECUTION_ORDER = (S1_WIRE_DISCOVERY_TARGET, S1_GRAPH_PROJECTION_TARGET)
S1_SUPPORTED_RMWS = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]

RULE_DISC_CRASH = "discovery.endpoint_signal_crash"
RULE_DISC_HANG_SPIN = "discovery.endpoint_hang_or_spinlock"
RULE_DISC_GRAPH_ERROR = "discovery.graph_api_exception_or_corrupt"
RULE_DISC_STALE_GHOST = "discovery.stale_ghost_entity_after_dispose"
RULE_DISC_ILLEGAL_MATCH = "discovery.illegal_match_or_guid_collision_break"
RULE_DISC_RESOURCE_SPIKE = "discovery.resource_exhaustion_spike"
RULE_DISC_CROSS_RMW_DIFF = "discovery.cross_rmw_differential"

S1_DISC_RULES = {
    RULE_DISC_CRASH: "Observer or peer terminated with fatal signal during SPDP/SEDP discovery or graph query.",
    RULE_DISC_HANG_SPIN: "Observer hung/deadlocked, entered CPU spin loop, or lost baseline peer communication.",
    RULE_DISC_GRAPH_ERROR: "ROS 2 discovery graph introspection API raised an exception or returned corrupted entries.",
    RULE_DISC_STALE_GHOST: "Disposed or lease-expired remote endpoint remained stale in ROS 2 discovery graph.",
    RULE_DISC_ILLEGAL_MATCH: "Incompatible type/entityKind matched erroneously or invalid SEDP entry projected as valid.",
    RULE_DISC_RESOURCE_SPIKE: "Discovery cache/proxy processing caused excessive VmRSS (>=64 MiB) or FD surge.",
    RULE_DISC_CROSS_RMW_DIFF: "Divergent discovery safety or graph projection behavior across Fast DDS vs Cyclone DDS.",
}

RSS_SPIKE_THRESHOLD_KB = 65536
FD_SPIKE_THRESHOLD = 32
CPU_SPIN_THRESHOLD_TICKS = 38


def s1_discovery_targets() -> dict[str, SemanticTarget]:
    common_kw = dict(
        target_revision=0,
        state_preconditions=[
            StateCondition("s1.spdp_captured", "preconditions_passed", "eq", True),
        ],
        state_steps=[
            StateStep("capture_spdp_sedp", "capture_authentic_builtin_discovery_templates"),
            StateStep("dispatch_discovery", "dispatch_spdp_sedp_protocol_sequence"),
            StateStep("reconcile_graph_and_health", "verify_ros_graph_snapshots_and_baseline_health"),
        ],
        observation_contract={
            "raw_schema": "r2f.s1-discovery-raw/v1",
            "signals": ["observer_exit", "graph_snapshots", "rx_events", "proc_metrics", "injected_packets"],
        },
        expected_effect_set={
            "safe_outcomes": ["discovery_clean_and_graph_consistent"],
            "anomaly_rules": list(S1_DISC_RULES.keys()),
        },
        rule_contract=dict(S1_DISC_RULES),
        evidence_policy={
            "persist_raw_packets_hex": True,
            "persist_sha256": True,
            "fresh_domain_replay_supported": True,
            "artifact_diet_on_pass": True,
        },
        rmw_applicability=list(S1_SUPPORTED_RMWS),
        control_contract={"post_mutation_health_probes": 5, "graph_snapshots": ["pre", "mid", "post"]},
    )
    wire_t = SemanticTarget(
        target_id=S1_WIRE_DISCOVERY_TARGET,
        intent_and_scope=(
            "Blackbox SPDP/SEDP ParameterList framing, GUID uniqueness, lease expiry, "
            "protocol version/vendor/builtin-set, and PDP<->EDP ordering conformance (DDS_three S1.B1, S1.B3)."
        ),
        mutation_slots=[
            MutationSlot("spdp_sedp_wire", "rtps_discovery_loopback", {"families": ["S1.B1", "S1.B3"]})
        ],
        **common_kw,
    )
    graph_t = SemanticTarget(
        target_id=S1_GRAPH_PROJECTION_TARGET,
        intent_and_scope=(
            "Blackbox builtin discovery to ROS 2 graph projection reconciliation, CFT/QoS/type "
            "matching predicates, multi-participant scoped lookup, and cross-RMW discovery (DDS_three S1.B3, S1.B4)."
        ),
        mutation_slots=[
            MutationSlot("discovery_graph_projection", "rtps_discovery_loopback", {"families": ["S1.B3", "S1.B4"]})
        ],
        **common_kw,
    )
    return {S1_WIRE_DISCOVERY_TARGET: wire_t, S1_GRAPH_PROJECTION_TARGET: graph_t}


@dataclass(frozen=True)
class S1DiscOperator:
    operator_id: str
    family: str
    target_id: str
    description: str
    capabilities: tuple[str, ...]
    mode: str = "wire_discovery"
    cross_rmw: bool = False
    namespace: str = "/"
    api_cft_expression: str | None = None
    api_cft_parameters: tuple[str, ...] = ()
    enable_type_mismatch_sub: bool = False
    enable_second_participant: bool = False
    post_dispose_wait_sec: float = 0.35
    expect_synth_visible_mid: bool = False
    expect_synth_cleared_post: bool = False
    expect_invalid_sedp_rejected: bool = False


S1_DISC_OPERATORS: dict[str, S1DiscOperator] = {
    op.operator_id: op
    for op in (
        # ==================== S1.B1: Participant Discovery Update, Lease, Profile, Identity ====================
        S1DiscOperator(
            operator_id="s1.b1.spdp_control_announce_dispose",
            family="S1.B1",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="Valid synthetic SPDP+SEDP announcement projected to ROS graph, then disposed cleanly.",
            capabilities=("S1.B1.pdp_announce_dispose_churn", "S1.B3.graph_projection_reconciliation"),
            expect_synth_visible_mid=True,
            expect_synth_cleared_post=True,
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_duplicate_local_guid",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP DATA(p) echoing observer's own GuidPrefix with altered user_data/lease (DDS_three #472).",
            capabilities=("S1.B1.spdp_guid_uniqueness",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_all_zero_guid",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP DATA(p) with all-zero PID_PARTICIPANT_GUID under valid RTPS header GuidPrefix.",
            capabilities=("S1.B1.spdp_guid_uniqueness",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_header_pid_guid_mismatch",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP DATA(p) where RTPS header GuidPrefix differs from PID_PARTICIPANT_GUID prefix.",
            capabilities=("S1.B1.spdp_guid_uniqueness",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_lease_zero_and_negative",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP DATA(p) carrying PID_PARTICIPANT_LEASE_DURATION=(0,0) and (-1, 0xFFFFFFFF).",
            capabilities=("S1.B1.spdp_lease_boundary",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_lease_short_expiry_cleanup",
            family="S1.B1",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="Synthetic SPDP+SEDP with 120ms lease duration verifying graph cleanup after 0.55s expiry.",
            capabilities=("S1.B1.spdp_lease_boundary", "S1.B3.graph_projection_reconciliation"),
            post_dispose_wait_sec=0.55,
            expect_synth_cleared_post=True,
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_version_vendor_boundaries",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP DATA(p) with protocol versions 1.0, 2.255, 0.0 and vendor IDs 0x0000/0xFFFF.",
            capabilities=("S1.B1.spdp_version_vendor_builtin",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_builtin_set_zero_and_all",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP DATA(p) declaring PID_BUILTIN_ENDPOINT_SET=0x00000000 then 0xFFFFFFFF + SEDP.",
            capabilities=("S1.B1.spdp_version_vendor_builtin",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_plen_overflow_no_sentinel",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP PL_CDR with PID_USER_DATA declared plen=0xFFF0 on 4-byte tail without PID_SENTINEL.",
            capabilities=("S1.B1.spdp_param_list_framing",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_unaligned_odd_plen",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP PL_CDR containing unaligned odd parameter lengths (plen=3, plen=1).",
            capabilities=("S1.B1.spdp_param_list_framing",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_property_and_userdata_seq_overflow",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP PL_CDR carrying PID_PROPERTY_LIST & PID_USER_DATA with huge inner sequence counts (0x20000001 / 0x7FFFFFFF).",
            capabilities=("S1.B1.spdp_param_list_framing",),
        ),
        S1DiscOperator(
            operator_id="s1.b1.pdp_multi_peer_churn_20",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="Rapid announce and immediate disposal of 20 distinct remote proxy participants (DDS_three #201/#223).",
            capabilities=("S1.B1.pdp_announce_dispose_churn",),
            expect_synth_cleared_post=True,
        ),
        S1DiscOperator(
            operator_id="s1.b1.spdp_locator_invalid_kind_port",
            family="S1.B1",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP carrying malformed metatraffic/default unicast locators (kind=-1, port=0/0xFFFFFFFF).",
            capabilities=("S1.B1.discovery_profile_transport",),
        ),
        # ==================== S1.B3: Endpoint Projection, PDP/EDP Race, Matching Predicates ====================
        S1DiscOperator(
            operator_id="s1.b3.sedp_orphan_before_spdp",
            family="S1.B3",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="Orphan SEDP DATA(w)+HEARTBEAT arriving before corresponding SPDP DATA(p).",
            capabilities=("S1.B3.pdp_edp_ordering_race",),
        ),
        S1DiscOperator(
            operator_id="s1.b3.pdp_edp_dispose_race_interleave",
            family="S1.B3",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SPDP announce -> SEDP DATA(w) -> immediate SPDP dispose -> late SEDP DATA(w/r) (DDS_three #8/#3770).",
            capabilities=("S1.B3.pdp_edp_ordering_race", "S1.B3.graph_projection_reconciliation"),
            expect_synth_cleared_post=True,
        ),
        S1DiscOperator(
            operator_id="s1.b3.sedp_topic_len_int32_max",
            family="S1.B3",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SEDP DATA(w) with PID_TOPIC_NAME CDR string length=0x7FFFFFFF inside 16B parameter.",
            capabilities=("S1.B3.sedp_topic_type_bounds",),
            expect_invalid_sedp_rejected=True,
        ),
        S1DiscOperator(
            operator_id="s1.b3.sedp_topic_invalid_utf8_no_nul",
            family="S1.B3",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="SEDP DATA(w) with invalid UTF-8 non-NUL topic name & empty type name projected to ROS graph (#168).",
            capabilities=("S1.B3.sedp_topic_type_bounds", "S1.B3.graph_projection_reconciliation"),
        ),
        S1DiscOperator(
            operator_id="s1.b3.sedp_non_ros_prefix_projection",
            family="S1.B3",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="SEDP DATA(w) advertising raw DDS topic without 'rt/' prefix and bare 'rt/' root topic.",
            capabilities=("S1.B3.graph_projection_reconciliation", "S1.B3.sedp_topic_type_bounds"),
        ),
        S1DiscOperator(
            operator_id="s1.b3.sedp_qos_illegal_enum_values",
            family="S1.B3",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SEDP DATA(w) carrying out-of-range Reliability/Durability/Ownership enum IDs (0x7FFFFFFF).",
            capabilities=("S1.B3.sedp_qos_predicate_bounds",),
        ),
        S1DiscOperator(
            operator_id="s1.b3.sedp_cft_property_overflow",
            family="S1.B3",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SEDP DATA(r) carrying PID_CONTENT_FILTER_PROPERTY with 512B SQL & parameter count 0x7FFFFFFF.",
            capabilities=("S1.B3.sedp_wire_cft_property",),
        ),
        S1DiscOperator(
            operator_id="s1.b3.api_cft_long_predicate_graph",
            family="S1.B3",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="Public ROS 2 API CFT subscription with >256B compound SQL expression & graph check.",
            capabilities=("S1.B3.api_cft_predicate_transition",),
            mode="api_only",
            api_cft_expression=(
                "data = %0 OR data = %1 OR "
                + " OR ".join(f"data <> 'PAD_{i:02d}_0123456789'" for i in range(10))
            ),
            api_cft_parameters=("SEED_X", "HEALTH_X"),
        ),
        S1DiscOperator(
            operator_id="s1.b3.cross_participant_scoped_lookup",
            family="S1.B3",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="Two local participants in distinct namespaces + synthetic peer announcement scoped graph check (#2).",
            capabilities=("S1.B3.cross_participant_scoped_lookup", "S1.B3.graph_projection_reconciliation"),
            enable_second_participant=True,
            expect_synth_cleared_post=True,
        ),
        S1DiscOperator(
            operator_id="s1.b3.cross_rmw_discovery_graph_reconcile",
            family="S1.B3",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="Cross-RMW Fast DDS <-> Cyclone DDS discovery, baseline delivery & ROS graph reconciliation.",
            capabilities=("S1.B3.cross_rmw_discovery_matching", "S1.B1.discovery_profile_transport"),
            mode="api_only",
            cross_rmw=True,
        ),
        # ==================== S1.B4: Precondition Barrier & Namespace/Type Mismatch Boundary ====================
        S1DiscOperator(
            operator_id="s1.b4.type_mismatch_namespace_boundary",
            family="S1.B4",
            target_id=S1_GRAPH_PROJECTION_TARGET,
            description="Same topic name with incompatible Int32 vs String types in scoped namespace must never match.",
            capabilities=("S1.B4.namespace_type_boundary", "S1.B4.readiness_barrier_precondition"),
            mode="api_only",
            namespace="/r2f_ns_b4",
            enable_type_mismatch_sub=True,
        ),
        S1DiscOperator(
            operator_id="s1.b4.sedp_endpoint_entity_kind_mismatch",
            family="S1.B4",
            target_id=S1_WIRE_DISCOVERY_TARGET,
            description="SEDP PublicationsWriter (0x000003c2) advertising a Reader entityKind (0x04) in PID_ENDPOINT_GUID.",
            capabilities=("S1.B4.namespace_type_boundary", "S1.B3.sedp_qos_predicate_bounds"),
            expect_invalid_sedp_rejected=True,
        ),
    )
}


def get_s1_disc_operator(operator_id: str) -> S1DiscOperator:
    if operator_id not in S1_DISC_OPERATORS:
        raise KeyError(f"unknown S1 discovery operator: {operator_id}")
    return S1_DISC_OPERATORS[operator_id]


def _make_synth_prefix(seed_tag: int) -> bytes:
    return b"\x01\x0f\x99\x77" + struct.pack("<II", 0x51000000 | (seed_tag & 0xFFFF), 0xA2000000 | ((seed_tag >> 8) & 0xFFFF))


def _patch_spdp_params(
    base_params: list[tuple[int, bytes]],
    synth_prefix: bytes,
    *,
    guid_override: bytes | None = None,
    lease_override: tuple[int, int] | None = None,
    version_override: tuple[int, int] | None = None,
    vendor_override: tuple[int, int] | None = None,
    builtin_set_override: int | None = None,
    locator_override: bytes | None = None,
    extra_params: list[tuple[int, bytes]] | None = None,
) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    target_guid = (synth_prefix + ENTITY_PARTICIPANT) if guid_override is None else guid_override
    seen_lease = False
    for pid, val in base_params:
        if pid == PID_PARTICIPANT_GUID:
            out.append((pid, target_guid))
        elif pid == PID_KEY_HASH:
            out.append((pid, target_guid))
        elif pid == PID_PARTICIPANT_LEASE_DURATION and lease_override is not None:
            out.append((pid, struct.pack("<iI", int(lease_override[0]), int(lease_override[1]) & 0xFFFFFFFF)))
            seen_lease = True
        elif pid == PID_PROTOCOL_VERSION and version_override is not None:
            out.append((pid, struct.pack("<BBH", version_override[0] & 0xFF, version_override[1] & 0xFF, 0)))
        elif pid == PID_VENDORID and vendor_override is not None:
            out.append((pid, struct.pack("<BBH", vendor_override[0] & 0xFF, vendor_override[1] & 0xFF, 0)))
        elif pid == PID_BUILTIN_ENDPOINT_SET and builtin_set_override is not None:
            out.append((pid, struct.pack("<I", builtin_set_override & 0xFFFFFFFF)))
        elif pid in (PID_METATRAFFIC_UNICAST_LOCATOR, PID_DEFAULT_UNICAST_LOCATOR) and locator_override is not None:
            out.append((pid, locator_override))
        else:
            out.append((pid, val))
    if lease_override is not None and not seen_lease:
        out.append((PID_PARTICIPANT_LEASE_DURATION, struct.pack("<iI", lease_override[0], lease_override[1] & 0xFFFFFFFF)))
    if extra_params:
        out.extend(extra_params)
    return out


def _build_spdp_dispose_packet(
    hdr_prefix: bytes,
    synth_prefix: bytes,
    seq_num: int = 2,
) -> bytes:
    part_guid = synth_prefix + ENTITY_PARTICIPANT
    iqos = build_inline_qos([
        (PID_KEY_HASH, part_guid),
        (PID_STATUS_INFO, b"\x00\x00\x00\x03"),  # DISPOSED | UNREGISTERED
    ])
    pl = encode_parameter_list([
        (PID_PARTICIPANT_GUID, part_guid),
        (PID_KEY_HASH, part_guid),
        (PID_STATUS_INFO, b"\x00\x00\x00\x03"),
    ])
    return build_rtps_builtin_data_packet(
        protocol_header_prefix=hdr_prefix,
        sender_guid_prefix=synth_prefix,
        dest_guid_prefix=None,
        reader_entity_id=ENTITY_SPDP_READER,
        writer_entity_id=ENTITY_SPDP_WRITER,
        seq_num=seq_num,
        pl_body=pl,
        data_flags=(FLAG_ENDIAN_LE | FLAG_INLINE_QOS | FLAG_KEY_PRESENT),
        inline_qos=iqos,
    )


def _patch_sedp_params(
    peer_sedp: RtpsBuiltinDataTemplate | None,
    synth_prefix: bytes,
    *,
    dds_topic_param: bytes,
    dds_type_param: bytes | None = None,
    endpoint_eid: bytes = b"\x00\x00\x21\x03",
    extra_params: list[tuple[int, bytes]] | None = None,
    replace_qos_illegal: bool = False,
) -> list[tuple[int, bytes]]:
    ep_guid = synth_prefix + endpoint_eid
    if peer_sedp is None:
        base = [
            (PID_ENDPOINT_GUID, ep_guid),
            (PID_PARTICIPANT_GUID, synth_prefix + ENTITY_PARTICIPANT),
            (PID_TOPIC_NAME, dds_topic_param),
            (PID_TYPE_NAME, dds_type_param or cdr_string_param(b"std_msgs::msg::dds_::String_")),
            (PID_RELIABILITY, struct.pack("<III", 2, 0, 0)),
            (PID_DURABILITY, struct.pack("<I", 0)),
        ]
    else:
        base = []
        seen_ep = False
        seen_topic = False
        for pid, val in peer_sedp.parameters:
            if pid in (PID_ENDPOINT_GUID, PID_KEY_HASH):
                base.append((pid, ep_guid))
                if pid == PID_ENDPOINT_GUID:
                    seen_ep = True
            elif pid == PID_PARTICIPANT_GUID:
                base.append((pid, synth_prefix + ENTITY_PARTICIPANT))
            elif pid == PID_TOPIC_NAME:
                base.append((pid, dds_topic_param))
                seen_topic = True
            elif pid == PID_TYPE_NAME and dds_type_param is not None:
                base.append((pid, dds_type_param))
            elif replace_qos_illegal and pid in (PID_RELIABILITY, PID_DURABILITY, PID_OWNERSHIP):
                base.append((pid, struct.pack("<III", 0x7FFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF)[: max(4, len(val))]))
            else:
                base.append((pid, val))
        if not seen_ep:
            base.insert(0, (PID_ENDPOINT_GUID, ep_guid))
        if not seen_topic:
            base.append((PID_TOPIC_NAME, dds_topic_param))
    if replace_qos_illegal:
        base.append((PID_OWNERSHIP, struct.pack("<I", 0x7FFFFFFF)))
    if extra_params:
        base.extend(extra_params)
    return base


def _materialize_s1_evolved(
    obs_spdp: RtpsBuiltinDataTemplate,
    peer_spdp: RtpsBuiltinDataTemplate,
    peer_sedp: RtpsBuiltinDataTemplate | None,
    synth_topic: str,
    mutation_spec: Mapping[str, Any],
) -> list[dict[str, Any]]:
    hdr_prefix = peer_spdp.header[:8]
    steps = list(mutation_spec.get("steps") or [])
    out: list[dict[str, Any]] = []
    dds_topic_ok = cdr_string_param(("rt" + synth_topic).encode("ascii"))

    for idx, st in enumerate(steps):
        sk = str(st["kind"])
        peer_slot = int(st.get("peer_slot", 1))
        spref = obs_spdp.guid_prefix if peer_slot == 0 else _make_synth_prefix(100 + peer_slot)
        delay = float(st.get("delay_ms", 12.0))

        if sk == "spdp_announce":
            lease = tuple(st["lease"]) if "lease" in st else None
            ver = tuple(st["version"]) if "version" in st else None
            bset = st.get("builtin_set")
            extra_p = None
            if st.get("prop_overflow"):
                extra_p = [(PID_PROPERTY_LIST, struct.pack("<IIII", 0x20000001, 2, 0x00000041, 0))]
            params = _patch_spdp_params(
                peer_spdp.parameters,
                spref,
                lease_override=lease,
                version_override=ver,
                builtin_set_override=bset,
                extra_params=extra_p,
            )
            overrides = {len(params) - 1: int(st["last_plen_override"])} if "last_plen_override" in st else None
            pl = encode_parameter_list(
                params,
                include_sentinel=bool(st.get("sentinel", True)),
                declared_len_overrides=overrides,
            )
            pkt = build_rtps_builtin_data_packet(
                protocol_header_prefix=hdr_prefix,
                sender_guid_prefix=spref,
                dest_guid_prefix=None,
                reader_entity_id=ENTITY_SPDP_READER,
                writer_entity_id=ENTITY_SPDP_WRITER,
                seq_num=idx + 1,
                pl_body=pl,
            )
            port_k = "meta_uc" if peer_slot == 0 else "spdp"
            out.append({"bytes": pkt, "port_kind": port_k, "kind": "SPDP", "delay_ms": delay})
        elif sk == "spdp_dispose":
            pkt = _build_spdp_dispose_packet(hdr_prefix, spref, seq_num=idx + 2)
            port_k = "meta_uc" if peer_slot == 0 else "spdp"
            out.append({"bytes": pkt, "port_kind": port_k, "kind": "SPDP_DISPOSE", "delay_ms": delay})
        elif sk == "sedp_pub":
            tmode = str(st.get("topic_mode", "valid"))
            if tmode == "huge_len":
                tp = struct.pack("<I", 0x7FFFFFFF) + b"rt/evo_huge\x00"
            elif tmode == "bad_utf8":
                tp = cdr_string_param(b"rt/evo_\xff\xfe\x81", add_nul=False)
            elif tmode == "empty":
                tp = struct.pack("<I", 0)
            else:
                tp = dds_topic_ok
            eid = bytes.fromhex(st.get("eid_hex", "00002103"))
            params = _patch_sedp_params(
                peer_sedp,
                spref,
                dds_topic_param=tp,
                endpoint_eid=eid,
                replace_qos_illegal=bool(st.get("illegal_qos", False)),
            )
            pl = encode_parameter_list(params, include_sentinel=bool(st.get("sentinel", True)))
            pkt = build_rtps_builtin_data_packet(
                protocol_header_prefix=hdr_prefix,
                sender_guid_prefix=spref,
                dest_guid_prefix=obs_spdp.guid_prefix,
                reader_entity_id=ENTITY_SEDP_PUB_READER,
                writer_entity_id=ENTITY_SEDP_PUB_WRITER,
                seq_num=int(st.get("seq_num", 1)),
                pl_body=pl,
                append_heartbeat=True,
                heartbeat_count=idx + 1,
            )
            out.append({"bytes": pkt, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": delay})
        elif sk == "sedp_sub_cft":
            cft_pay = (
                cdr_string_param(b"cft_evo")
                + cdr_string_param(b"std_msgs::msg::dds_::String_")
                + cdr_string_param(b"DDSSQL")
                + cdr_string_param(b"data LIKE %0 " + (b"AND data <> 'X' " * 20))
                + struct.pack("<I", int(st.get("param_count", 0x7FFFFFFF)) & 0xFFFFFFFF)
            )
            params = _patch_sedp_params(
                peer_sedp,
                spref,
                dds_topic_param=dds_topic_ok,
                endpoint_eid=b"\x00\x00\x31\x04",
                extra_params=[(PID_CONTENT_FILTER_PROPERTY, cft_pay)],
            )
            pl = encode_parameter_list(params)
            pkt = build_rtps_builtin_data_packet(
                protocol_header_prefix=hdr_prefix,
                sender_guid_prefix=spref,
                dest_guid_prefix=obs_spdp.guid_prefix,
                reader_entity_id=ENTITY_SEDP_SUB_READER,
                writer_entity_id=ENTITY_SEDP_SUB_WRITER,
                seq_num=1,
                pl_body=pl,
                append_heartbeat=True,
                heartbeat_count=idx + 1,
            )
            out.append({"bytes": pkt, "port_kind": "meta_uc", "kind": "SEDP_SUB_CFT", "delay_ms": delay})
    return out


S1_BFS_PRIMITIVES: tuple[tuple[str, str], ...] = (
    ("spdp_zero_guid", "S1.B1"),
    ("spdp_bad_lease", "S1.B1"),
    ("spdp_bad_framing", "S1.B1"),
    ("spdp_dispose", "S1.B1"),
    ("sedp_pub_bad_utf8", "S1.B3"),
    ("sedp_pub_illegal_qos", "S1.B3"),
    ("sedp_pub_huge_len", "S1.B3"),
    ("sedp_sub_cft", "S1.B3"),
)


def _s1_step_from_primitive(prim: str, rng: random.Random) -> tuple[dict[str, Any], list[str]]:
    if prim == "spdp_zero_guid":
        return {"kind": "spdp_announce", "peer_slot": 0, "delay_ms": 8.0}, ["S1.B1.spdp_guid_uniqueness"]
    if prim == "spdp_bad_lease":
        return {"kind": "spdp_announce", "peer_slot": 1, "delay_ms": 8.0, "lease": rng.choice([[0, 0], [-1, -1]])}, ["S1.B1.spdp_lease_boundary"]
    if prim == "spdp_bad_framing":
        return {"kind": "spdp_announce", "peer_slot": 2, "delay_ms": 8.0, "sentinel": False, "last_plen_override": 0xFFF0, "prop_overflow": True}, ["S1.B1.spdp_param_list_framing"]
    if prim == "spdp_dispose":
        return {"kind": "spdp_dispose", "peer_slot": 1, "delay_ms": 12.0}, ["S1.B1.pdp_announce_dispose_churn", "S1.B3.pdp_edp_ordering_race"]
    if prim == "sedp_pub_bad_utf8":
        return {"kind": "sedp_pub", "peer_slot": 1, "delay_ms": 8.0, "topic_mode": "bad_utf8", "illegal_qos": False, "eid_hex": "00002103"}, ["S1.B3.sedp_topic_type_bounds"]
    if prim == "sedp_pub_illegal_qos":
        return {"kind": "sedp_pub", "peer_slot": 2, "delay_ms": 8.0, "topic_mode": "valid", "illegal_qos": True, "eid_hex": "00002104"}, ["S1.B3.pdp_edp_ordering_race"]
    if prim == "sedp_pub_huge_len":
        return {"kind": "sedp_pub", "peer_slot": 1, "delay_ms": 8.0, "topic_mode": "huge_len", "illegal_qos": False, "eid_hex": "00002103"}, ["S1.B3.sedp_topic_type_bounds"]
    return {"kind": "sedp_sub_cft", "peer_slot": 1, "delay_ms": 8.0, "param_count": rng.choice([0, 257, 0x7FFFFFFF])}, ["S1.B3.sedp_wire_cft_property"]


def generate_s1_evolved_case(
    rng: random.Random,
    *,
    evolution_index: int,
    rmws: list[str],
    seed: int = 0,
    bfs_ops: Sequence[str] | None = None,
    rmw_override: str | None = None,
    depth_override: int | None = None,
) -> dict[str, Any]:
    """Deterministically synthesize a Depth-2/3 multi-step SPDP<->SEDP discovery sequence."""
    rmw = str(rmw_override) if rmw_override else rmws[evolution_index % len(rmws)]
    steps: list[dict[str, Any]] = []
    caps: list[str] = ["S1.B3.graph_projection_reconciliation"]

    if bfs_ops:
        for prim in bfs_ops:
            st, st_caps = _s1_step_from_primitive(str(prim), rng)
            steps.append(st)
            caps.extend(st_caps)
        depth_val = int(depth_override or len(bfs_ops))
        chain = "s1.bfs." + "+".join(str(p) for p in bfs_ops)
        return {
            "depth": depth_val,
            "operator_id": "s1.composed.depth2",
            "operator_chain": chain,
            "family": "S1.B3" if any(s["kind"].startswith("sedp") for s in steps) else "S1.B1",
            "capabilities": sorted(set(caps)),
            "target_id": S1_WIRE_DISCOVERY_TARGET,
            "rmw": rmw,
            "peer_rmw": rmw,
            "mode": "wire_discovery",
            "seed": seed,
            "mutation_spec": {"operator_id": "s1.composed.depth2", "steps": steps},
        }

    n_steps = rng.randint(2, 5)

    for _ in range(n_steps):
        sk = rng.choice(["spdp_announce", "sedp_pub", "spdp_dispose", "sedp_sub_cft"])
        slot = rng.choice([0, 1, 1, 2])
        st: dict[str, Any] = {"kind": sk, "peer_slot": slot, "delay_ms": rng.choice([5.0, 12.0, 25.0])}
        if sk == "spdp_announce":
            if slot == 0:
                caps.append("S1.B1.spdp_guid_uniqueness")
            if rng.random() < 0.35:
                st["lease"] = rng.choice([[0, 0], [0, 0x10000000], [-1, -1]])
                caps.append("S1.B1.spdp_lease_boundary")
            if rng.random() < 0.3:
                st["builtin_set"] = rng.choice([0, 0xFFFFFFFF])
                caps.append("S1.B1.spdp_version_vendor_builtin")
            if rng.random() < 0.25:
                st["sentinel"] = False
                st["last_plen_override"] = 0xFFF0
                caps.append("S1.B1.spdp_param_list_framing")
            if rng.random() < 0.25:
                st["prop_overflow"] = True
                caps.append("S1.B1.spdp_param_list_framing")
        elif sk == "sedp_pub":
            st["topic_mode"] = rng.choice(["valid", "huge_len", "bad_utf8", "empty"])
            st["illegal_qos"] = rng.random() < 0.35
            st["eid_hex"] = rng.choice(["00002103", "00002104"])
            caps.extend(["S1.B3.pdp_edp_ordering_race", "S1.B3.sedp_topic_type_bounds"])
        elif sk == "spdp_dispose":
            caps.extend(["S1.B1.pdp_announce_dispose_churn", "S1.B3.pdp_edp_ordering_race"])
        elif sk == "sedp_sub_cft":
            st["param_count"] = rng.choice([0, 257, 0x7FFFFFFF])
            caps.append("S1.B3.sedp_wire_cft_property")
        steps.append(st)

    chain = "s1.evo." + "+".join(s["kind"] for s in steps)
    return {
        "depth": 2,
        "operator_id": "s1.composed.depth2",
        "operator_chain": chain,
        "family": "S1.B3" if any(s["kind"].startswith("sedp") for s in steps) else "S1.B1",
        "capabilities": sorted(set(caps)),
        "target_id": S1_WIRE_DISCOVERY_TARGET,
        "rmw": rmw,
        "peer_rmw": rmw,
        "mode": "wire_discovery",
        "seed": seed,
        "mutation_spec": {"operator_id": "s1.composed.depth2", "steps": steps},
    }


def materialize_s1_discovery_packets(
    *,
    obs_spdp: RtpsBuiltinDataTemplate,
    peer_spdp: RtpsBuiltinDataTemplate,
    peer_sedp: RtpsBuiltinDataTemplate | None,
    synth_topic: str,
    mutation_spec: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Materialize SPDP/SEDP discovery UDP packets from authentic loopback templates."""
    op = str(mutation_spec["operator_id"])
    if op == "s1.composed.depth2":
        return _materialize_s1_evolved(obs_spdp, peer_spdp, peer_sedp, synth_topic, mutation_spec)

    hdr_prefix = peer_spdp.header[:8]
    spref = _make_synth_prefix(1)
    dds_topic_ok = cdr_string_param(("rt" + synth_topic).encode("ascii"))

    def _spdp_pkt(params, *, prefix=spref, seq=1, sentinel=True, pad=True, overrides=None):
        pl = encode_parameter_list(params, include_sentinel=sentinel, pad_values=pad, declared_len_overrides=overrides)
        return build_rtps_builtin_data_packet(
            protocol_header_prefix=hdr_prefix,
            sender_guid_prefix=prefix,
            dest_guid_prefix=None,
            reader_entity_id=ENTITY_SPDP_READER,
            writer_entity_id=ENTITY_SPDP_WRITER,
            seq_num=seq,
            pl_body=pl,
            pad_to_4=pad,
        )

    def _sedp_pub_pkt(params, *, prefix=spref, seq=1, sentinel=True):
        pl = encode_parameter_list(params, include_sentinel=sentinel)
        return build_rtps_builtin_data_packet(
            protocol_header_prefix=hdr_prefix,
            sender_guid_prefix=prefix,
            dest_guid_prefix=obs_spdp.guid_prefix,
            reader_entity_id=ENTITY_SEDP_PUB_READER,
            writer_entity_id=ENTITY_SEDP_PUB_WRITER,
            seq_num=seq,
            pl_body=pl,
            append_heartbeat=True,
            heartbeat_count=seq,
        )

    if op in ("s1.b1.spdp_control_announce_dispose", "s1.b3.cross_participant_scoped_lookup"):
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok))
        p_disp = _build_spdp_dispose_packet(hdr_prefix, spref, seq_num=2)
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 25.0},
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 25.0},
            {"phase": "mid_snap_barrier"},
            {"bytes": p_disp, "port_kind": "spdp", "kind": "SPDP_DISPOSE", "delay_ms": 20.0},
        ]

    if op == "s1.b1.spdp_duplicate_local_guid":
        params = _patch_spdp_params(
            obs_spdp.parameters,
            obs_spdp.guid_prefix,
            extra_params=[(PID_USER_DATA, struct.pack("<I", 8) + b"DUPGUID!")],
        )
        p_ann = _spdp_pkt(params, prefix=obs_spdp.guid_prefix, seq=1)
        p_disp = _build_spdp_dispose_packet(hdr_prefix, obs_spdp.guid_prefix, seq_num=2)
        return [
            {"bytes": p_ann, "port_kind": "meta_uc", "kind": "SPDP", "delay_ms": 15.0},
            {"bytes": p_disp, "port_kind": "meta_uc", "kind": "SPDP_DISPOSE", "delay_ms": 15.0},
        ]

    if op == "s1.b1.spdp_all_zero_guid":
        params = _patch_spdp_params(peer_spdp.parameters, spref, guid_override=(b"\x00" * 16))
        return [{"bytes": _spdp_pkt(params), "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0}]

    if op == "s1.b1.spdp_header_pid_guid_mismatch":
        other_guid = _make_synth_prefix(99) + ENTITY_PARTICIPANT
        params = _patch_spdp_params(peer_spdp.parameters, spref, guid_override=other_guid)
        return [{"bytes": _spdp_pkt(params), "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0}]

    if op == "s1.b1.spdp_lease_zero_and_negative":
        p1 = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref, lease_override=(0, 0)), seq=1)
        p2 = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, _make_synth_prefix(2), lease_override=(-1, -1)), prefix=_make_synth_prefix(2), seq=1)
        return [
            {"bytes": p1, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 15.0},
            {"bytes": p2, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0},
        ]

    if op == "s1.b1.spdp_lease_short_expiry_cleanup":
        # ~120ms lease duration (0 sec, 0x1EB851EB fraction)
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref, lease_override=(0, 0x1EB851EB)))
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok))
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 10.0},
        ]

    if op == "s1.b1.spdp_version_vendor_boundaries":
        pkts = []
        for i, (ver, ven) in enumerate([((1, 0), (0, 0)), ((2, 255), (255, 255)), ((0, 0), (1, 15))]):
            pf = _make_synth_prefix(10 + i)
            params = _patch_spdp_params(peer_spdp.parameters, pf, version_override=ver, vendor_override=ven)
            pkts.append({"bytes": _spdp_pkt(params, prefix=pf), "port_kind": "spdp", "kind": "SPDP", "delay_ms": 10.0})
        return pkts

    if op == "s1.b1.spdp_builtin_set_zero_and_all":
        p1 = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref, builtin_set_override=0), seq=1)
        p2 = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref, builtin_set_override=0xFFFFFFFF), seq=2)
        p3 = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok))
        return [
            {"bytes": p1, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 12.0},
            {"bytes": p2, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 12.0},
            {"bytes": p3, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 0.0},
        ]

    if op == "s1.b1.spdp_plen_overflow_no_sentinel":
        params = _patch_spdp_params(peer_spdp.parameters, spref, extra_params=[(PID_USER_DATA, b"ABCD")])
        pkt = _spdp_pkt(params, sentinel=False, overrides={len(params) - 1: 0xFFF0})
        return [{"bytes": pkt, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0}]

    if op == "s1.b1.spdp_unaligned_odd_plen":
        params = [
            (PID_PARTICIPANT_GUID, spref + ENTITY_PARTICIPANT),
            (PID_ENTITY_NAME, b"ODD"),
            (PID_USER_DATA, b"X"),
        ]
        pkt = _spdp_pkt(params, pad=False)
        return [{"bytes": pkt, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0}]

    if op == "s1.b1.spdp_property_and_userdata_seq_overflow":
        p_prop = _spdp_pkt(
            _patch_spdp_params(
                peer_spdp.parameters,
                spref,
                extra_params=[(PID_PROPERTY_LIST, struct.pack("<IIII", 0x20000001, 2, 0x00000041, 0))],
            ),
            seq=1,
        )
        pf2 = _make_synth_prefix(2)
        p_ud = _spdp_pkt(
            _patch_spdp_params(
                peer_spdp.parameters,
                pf2,
                extra_params=[(PID_USER_DATA, struct.pack("<III", 0x7FFFFFFF, 0x656E636C, 0x3D617665))],
            ),
            prefix=pf2,
            seq=1,
        )
        return [
            {"bytes": p_prop, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 15.0},
            {"bytes": p_ud, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0},
        ]

    if op == "s1.b1.pdp_multi_peer_churn_20":
        out = []
        for i in range(20):
            pf = _make_synth_prefix(200 + i)
            pa = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, pf), prefix=pf, seq=1)
            pd = _build_spdp_dispose_packet(hdr_prefix, pf, seq_num=2)
            out.append({"bytes": pa, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 2.0})
            out.append({"bytes": pd, "port_kind": "spdp", "kind": "SPDP_DISPOSE", "delay_ms": 2.0})
        return out

    if op == "s1.b1.spdp_locator_invalid_kind_port":
        bad_loc = struct.pack("<iI", -1, 0) + (b"\xff" * 16)
        params = _patch_spdp_params(peer_spdp.parameters, spref, locator_override=bad_loc)
        return [{"bytes": _spdp_pkt(params), "port_kind": "spdp", "kind": "SPDP", "delay_ms": 0.0}]

    if op == "s1.b3.sedp_orphan_before_spdp":
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok))
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        return [
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 30.0},
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
        ]

    if op == "s1.b3.pdp_edp_dispose_race_interleave":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref), seq=1)
        p_sedp1 = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok), seq=1)
        p_disp = _build_spdp_dispose_packet(hdr_prefix, spref, seq_num=2)
        p_sedp2 = _sedp_pub_pkt(
            _patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok, endpoint_eid=b"\x00\x00\x22\x03"),
            seq=2,
        )
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 5.0},
            {"bytes": p_sedp1, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 2.0},
            {"bytes": p_disp, "port_kind": "spdp", "kind": "SPDP_DISPOSE", "delay_ms": 2.0},
            {"bytes": p_sedp2, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 15.0},
        ]

    if op == "s1.b3.sedp_topic_len_int32_max":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        bad_topic = struct.pack("<I", 0x7FFFFFFF) + b"rt/overflow\x00"
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=bad_topic))
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 0.0},
        ]

    if op == "s1.b3.sedp_topic_invalid_utf8_no_nul":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        bad_topic = cdr_string_param(b"rt/bad_\xff\xfe\x80\x99", add_nul=False)
        empty_type = struct.pack("<I", 0)
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=bad_topic, dds_type_param=empty_type))
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 15.0},
        ]

    if op == "s1.b3.sedp_non_ros_prefix_projection":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        p_s1 = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=cdr_string_param(b"raw_dds_no_rt_prefix")), seq=1)
        p_s2 = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=cdr_string_param(b"rt/"), endpoint_eid=b"\x00\x00\x22\x03"), seq=2)
        p_s3 = _sedp_pub_pkt(
            _patch_sedp_params(
                peer_sedp,
                spref,
                dds_topic_param=cdr_string_param(b"rt"),
                dds_type_param=cdr_string_param(b"bad::dds_::_"),
                endpoint_eid=b"\x00\x00\x23\x03",
            ),
            seq=3,
        )
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_s1, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 10.0},
            {"bytes": p_s2, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 10.0},
            {"bytes": p_s3, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 10.0},
        ]

    if op == "s1.b3.sedp_qos_illegal_enum_values":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok, replace_qos_illegal=True))
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 0.0},
        ]

    if op == "s1.b3.sedp_cft_property_overflow":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        cft_val = (
            cdr_string_param(b"cft_s1")
            + cdr_string_param(b"std_msgs::msg::dds_::String_")
            + cdr_string_param(b"DDSSQL")
            + cdr_string_param(b"data LIKE %0 " + (b"OR data = 'A' " * 36))
            + struct.pack("<I", 0x7FFFFFFF)
            + cdr_string_param(b"P0")
        )
        params = _patch_sedp_params(
            peer_sedp,
            spref,
            dds_topic_param=dds_topic_ok,
            endpoint_eid=b"\x00\x00\x31\x04",
            extra_params=[(PID_CONTENT_FILTER_PROPERTY, cft_val)],
        )
        pl = encode_parameter_list(params)
        p_sedp_r = build_rtps_builtin_data_packet(
            protocol_header_prefix=hdr_prefix,
            sender_guid_prefix=spref,
            dest_guid_prefix=obs_spdp.guid_prefix,
            reader_entity_id=ENTITY_SEDP_SUB_READER,
            writer_entity_id=ENTITY_SEDP_SUB_WRITER,
            seq_num=1,
            pl_body=pl,
            append_heartbeat=True,
            heartbeat_count=1,
        )
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_sedp_r, "port_kind": "meta_uc", "kind": "SEDP_SUB_CFT", "delay_ms": 0.0},
        ]

    if op == "s1.b4.sedp_endpoint_entity_kind_mismatch":
        p_spdp = _spdp_pkt(_patch_spdp_params(peer_spdp.parameters, spref))
        # Writer builtin channel (0x000003c2) advertising Reader entityKind (0x04)
        p_sedp = _sedp_pub_pkt(_patch_sedp_params(peer_sedp, spref, dds_topic_param=dds_topic_ok, endpoint_eid=b"\x00\x00\x21\x04"))
        return [
            {"bytes": p_spdp, "port_kind": "spdp", "kind": "SPDP", "delay_ms": 20.0},
            {"bytes": p_sedp, "port_kind": "meta_uc", "kind": "SEDP_PUB", "delay_ms": 0.0},
        ]

    if op in (
        "s1.b3.api_cft_long_predicate_graph",
        "s1.b3.cross_rmw_discovery_graph_reconcile",
        "s1.b4.type_mismatch_namespace_boundary",
    ):
        return []

    raise ValueError(f"unsupported S1 discovery operator: {op}")


class S1DiscoveryMutationProvider:
    def prepare(self, scenario) -> dict[str, Any]:
        params = dict(getattr(scenario, "parameters", None) or {})
        op_id = str(params["operator_id"])
        nonce = str(params.get("nonce", "s1case"))
        base_topic = str(params.get("base_topic", f"/r2f_s1_base_{nonce}"))
        synth_topic = str(params.get("synth_topic", f"/r2f_s1_synth_{nonce}"))

        if op_id == "s1.composed.depth2":
            return {
                "operator_id": "s1.composed.depth2",
                "operator_chain": str(params.get("operator_chain", "s1.composed.depth2")),
                "family": str(params.get("family", "S1.B3")),
                "capabilities": list(params.get("capabilities", [])),
                "target_id": str(getattr(scenario, "target_id", S1_WIRE_DISCOVERY_TARGET)),
                "mode": "wire_discovery",
                "peer_rmw": params.get("peer_rmw"),
                "nonce": nonce,
                "base_topic": base_topic,
                "synth_topic": synth_topic,
                "mutation_spec": dict(params["mutation_spec"]),
            }

        op = get_s1_disc_operator(op_id)
        return {
            "operator_id": op.operator_id,
            "operator_chain": str(params.get("operator_chain", op.operator_id)),
            "family": op.family,
            "capabilities": list(op.capabilities),
            "target_id": op.target_id,
            "mode": op.mode,
            "peer_rmw": params.get("peer_rmw"),
            "namespace": op.namespace,
            "api_cft_expression": op.api_cft_expression,
            "api_cft_parameters": list(op.api_cft_parameters),
            "enable_type_mismatch_sub": op.enable_type_mismatch_sub,
            "enable_second_participant": op.enable_second_participant,
            "post_dispose_wait_sec": op.post_dispose_wait_sec,
            "expect_synth_visible_mid": op.expect_synth_visible_mid,
            "expect_synth_cleared_post": op.expect_synth_cleared_post,
            "expect_invalid_sedp_rejected": op.expect_invalid_sedp_rejected,
            "nonce": nonce,
            "base_topic": base_topic,
            "synth_topic": synth_topic,
            "mutation_spec": {"operator_id": op.operator_id},
        }


def _is_crash(exit_info: Mapping[str, Any]) -> bool:
    if exit_info.get("timed_out"):
        return False
    sig = exit_info.get("signal_name")
    rc = exit_info.get("returncode")
    return bool(sig is not None or (isinstance(rc, int) and (rc < 0 or rc >= 128)))


class S1DiscoveryFactProducer:
    def produce(self, raw: Mapping[str, Any]) -> dict[str, Any]:
        if "raw" in raw and isinstance(raw["raw"], Mapping):
            record = dict(raw["raw"])
            raw_path = raw.get("raw_path")
            raw_sha256 = raw.get("raw_sha256")
        elif "raw_path" in raw:
            raw_path = str(raw["raw_path"])
            raw_sha256 = raw.get("raw_sha256")
            lines = Path(raw_path).read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[-1]) if lines else {}
        else:
            record = dict(raw)
            raw_path = None
            raw_sha256 = None

        nonce = str(record.get("nonce", ""))
        mode = str(record.get("mode", "wire_discovery"))
        rx = list(record.get("rx_events", []))
        snaps = dict(record.get("graph_snapshots", {}))
        obs_exit = dict(record.get("observer_exit", {}))
        peer_exit = dict(record.get("peer_exit", {}))
        pm = dict(record.get("proc_metrics", {}))
        seed_info = dict(record.get("seed_info", {}))
        injected = list(record.get("injected_packets", []))

        seed_rx = [e for e in rx if e.get("event") == "rx" and str(e.get("value", "")).startswith(f"SEED_{nonce}_")]
        health_rx = [e for e in rx if e.get("event") == "rx" and str(e.get("value", "")).startswith(f"HEALTH_{nonce}_")]
        mismatch_rx = [e for e in rx if e.get("event") == "mismatch_rx"]

        if mode == "api_only":
            action_ok = (record.get("harness_error") is None) and (record.get("inject_error") is None)
        else:
            action_ok = (
                bool(record.get("obs_spdp_captured"))
                and bool(record.get("peer_spdp_captured"))
                and len(injected) > 0
                and record.get("inject_error") is None
            )

        mid_snap = dict(snaps.get("mid") or {})
        post_snap = dict(snaps.get("post") or {})
        expect_mid = bool(record.get("expect_synth_visible_mid", False))
        mid_ok = (
            (not expect_mid)
            or _is_crash(obs_exit)
            or bool(obs_exit.get("timed_out"))
            or bool(mid_snap.get("synth_topic_visible"))
            or int(mid_snap.get("synth_pub_count", 0)) > 0
        )

        pre = PreconditionReport(
            checks=(
                PreconditionCheck("baseline_seed_received", len(seed_rx) >= 1, "" if seed_rx else "seed_not_received"),
                PreconditionCheck("discovery_action_dispatched", action_ok, "" if action_ok else str(record.get("harness_error") or record.get("sniff_error") or record.get("inject_error") or "spdp_template_missing")),
                PreconditionCheck("positive_control_mid_projected", mid_ok, "" if mid_ok else "synth_not_projected_mid"),
            )
        )

        graph_errors = [
            f"{ph}: {s.get('graph_error')}"
            for ph, s in snaps.items()
            if isinstance(s, Mapping) and s.get("graph_error")
        ]
        for ph, s in snaps.items():
            if isinstance(s, Mapping):
                for qerr in s.get("topic_query_errors") or []:
                    graph_errors.append(f"{ph}.topic_query: {qerr}")
        if record.get("api_cft_error"):
            graph_errors.append(f"api_cft: {record.get('api_cft_error')}")

        return {
            "schema": "r2f.s1-discovery-facts/v1",
            "mode": mode,
            "target_id": record.get("target_id"),
            "operator_id": record.get("operator_id"),
            "operator_chain": record.get("operator_chain", record.get("operator_id")),
            "family": record.get("family"),
            "capabilities": list(record.get("capabilities") or []),
            "rmw": record.get("rmw"),
            "peer_rmw": record.get("peer_rmw", record.get("rmw")),
            "domain_id": record.get("domain_id"),
            "preconditions": pre.to_dict(),
            "preconditions_passed": pre.passed,
            "injected_packet_count": len(injected),
            "injected_packet_hashes": [p.get("raw_sha256") for p in injected[:16]],
            "seed_received_count": len(seed_rx),
            "health_received_count": len(health_rx),
            "health_probe_passed": len(health_rx) > 0,
            "mismatch_matched": int(seed_info.get("mismatch_matched", 0)),
            "mismatch_rx_count": len(mismatch_rx),
            "api_cft_error": record.get("api_cft_error"),
            "graph_errors": graph_errors,
            "mid_synth_visible": bool(mid_snap.get("synth_topic_visible")),
            "mid_synth_pub_count": int(mid_snap.get("synth_pub_count", 0)),
            "post_synth_visible": bool(post_snap.get("synth_topic_visible")),
            "post_synth_pub_count": int(post_snap.get("synth_pub_count", 0)),
            "post_base_pub_count": int(post_snap.get("base_pub_count", 1)),
            "post_topics": post_snap.get("topics", []),
            "expect_synth_visible_mid": bool(record.get("expect_synth_visible_mid", False)),
            "expect_synth_cleared_post": bool(record.get("expect_synth_cleared_post", False)),
            "expect_invalid_sedp_rejected": bool(record.get("expect_invalid_sedp_rejected", False)),
            "obs_signal_crash": _is_crash(obs_exit),
            "peer_signal_crash": _is_crash(peer_exit),
            "obs_signal": obs_exit.get("signal_name"),
            "obs_returncode": obs_exit.get("returncode"),
            "obs_timed_out": bool(obs_exit.get("timed_out", False)),
            "rss_delta_kb": pm.get("rss_delta_kb"),
            "fd_delta": pm.get("fd_delta"),
            "cpu_delta_ticks": pm.get("cpu_delta_ticks"),
            "elapsed_sec": record.get("elapsed_sec"),
            "raw_path": raw_path,
            "raw_sha256": raw_sha256,
        }


def derive_s1_disc_candidate_key(facts: Mapping[str, Any], verdict: Mapping[str, Any]) -> CandidateKey:
    rule_id = str(verdict.get("rule_id") or "unknown")
    rmw = str(facts.get("rmw") or "unknown")
    op_chain = str(facts.get("operator_chain") or facts.get("operator_id") or "unknown")
    fam = str(facts.get("family") or "S1")

    if rule_id == RULE_DISC_CRASH:
        bucket = f"crash:{facts.get('obs_signal')}:{fam}"
        dsig = str(facts.get("obs_signal"))
    elif rule_id == RULE_DISC_HANG_SPIN:
        if (facts.get("cpu_delta_ticks") or 0) >= CPU_SPIN_THRESHOLD_TICKS:
            bucket = f"spinlock:cpu:{fam}"
        elif facts.get("obs_timed_out"):
            bucket = f"hang:teardown_timeout:{fam}"
        else:
            bucket = f"hang:baseline_health_lost:{fam}"
        dsig = f"to={facts.get('obs_timed_out')}_cpu={facts.get('cpu_delta_ticks')}_h={facts.get('health_received_count')}"
    elif rule_id == RULE_DISC_GRAPH_ERROR:
        first_err = str((facts.get("graph_errors") or ["corrupt"])[0])
        if first_err.startswith("api_cft:"):
            err_kind = "api_cft"
        elif "UnicodeDecodeError" in first_err:
            err_kind = "utf8_decode"
        elif "topic_query:" in first_err:
            err_kind = "invalid_projected_topic"
        else:
            err_kind = "demangle_exception"
        bucket = f"graph_err:{err_kind}:{fam}"
        dsig = first_err[:48]
    elif rule_id == RULE_DISC_STALE_GHOST:
        bucket = f"stale_ghost:{fam}"
        dsig = f"post_pub={facts.get('post_synth_pub_count')}"
    elif rule_id == RULE_DISC_ILLEGAL_MATCH:
        bucket = f"illegal_match:{fam}"
        dsig = f"mm={facts.get('mismatch_matched')}_post={facts.get('post_synth_pub_count')}"
    elif rule_id == RULE_DISC_RESOURCE_SPIKE:
        bucket = f"resource_spike:{fam}"
        dsig = f"rss={facts.get('rss_delta_kb')}_fd={facts.get('fd_delta')}"
    else:
        bucket = f"other:{fam}"
        dsig = op_chain

    return make_candidate_key(
        module_id="s1",
        rmw=rmw,
        rule_id=rule_id,
        failure_bucket=bucket,
        operator_chain=op_chain,
        msg_type="SPDP_SEDP",
        delivery_signature=dsig,
    )


class S1DiscoveryOracle:
    def evaluate(self, scenario, facts: Mapping[str, Any]) -> dict[str, Any]:
        op_id = facts.get("operator_id")
        family = facts.get("family")
        rmw = facts.get("rmw")
        target_id = facts.get("target_id") or getattr(scenario, "target_id", S1_WIRE_DISCOVERY_TARGET)

        pre = facts.get("preconditions")
        pre_ok = bool(pre.get("passed")) if isinstance(pre, Mapping) else bool(facts.get("preconditions_passed"))
        if not pre_ok:
            return {
                "verdict": "inconclusive",
                "candidate_eligible": False,
                "rule_id": None,
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": (pre.get("failure_reason") if isinstance(pre, Mapping) else None) or "precondition_failed",
            }

        # 1. Fatal signal crash
        if facts.get("obs_signal_crash") or facts.get("peer_signal_crash"):
            sig = facts.get("obs_signal") or f"rc={facts.get('obs_returncode')}"
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_CRASH,
                "severity": "high",
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": f"Discovery node crashed with {sig} on {rmw} under {op_id}.",
            }
            v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
            return v

        # 2. Hang / teardown deadlock / CPU spinlock / lost baseline health
        cpu_d = facts.get("cpu_delta_ticks")
        if (
            facts.get("obs_timed_out")
            or (isinstance(cpu_d, int) and cpu_d >= CPU_SPIN_THRESHOLD_TICKS)
            or not facts.get("health_probe_passed")
        ):
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_HANG_SPIN,
                "severity": "high",
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Discovery hang/spin or baseline communication loss on {rmw} under {op_id} "
                    f"(timed_out={facts.get('obs_timed_out')}, cpu_ticks={cpu_d}, "
                    f"health={facts.get('health_received_count')})."
                ),
            }
            v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
            return v

        # 3. ROS 2 discovery graph API exception or non-UTF8/corrupted topic projection
        if facts.get("graph_errors"):
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_GRAPH_ERROR,
                "severity": "high",
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": f"ROS 2 discovery graph API failed on {rmw} under {op_id}: {facts['graph_errors'][0]}",
            }
            v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
            return v

        for t_entry in facts.get("post_topics") or []:
            t_name = str(t_entry[0]) if t_entry else ""
            t_types = list(t_entry[1]) if len(t_entry) > 1 else []
            if t_name == "" or any(tt == "" for tt in t_types) or "\ufffd" in t_name:
                v = {
                    "verdict": "anomaly",
                    "candidate_eligible": True,
                    "rule_id": RULE_DISC_GRAPH_ERROR,
                    "severity": "medium",
                    "target_id": target_id,
                    "operator_id": op_id,
                    "family": family,
                    "rmw": rmw,
                    "reason": f"Malformed topic/type entry projected into ROS 2 graph on {rmw}: {t_entry!r}",
                }
                v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
                return v

        # 4. Resource exhaustion spike
        rss_d = facts.get("rss_delta_kb")
        fd_d = facts.get("fd_delta")
        if (isinstance(rss_d, int) and rss_d >= RSS_SPIKE_THRESHOLD_KB) or (
            isinstance(fd_d, int) and fd_d >= FD_SPIKE_THRESHOLD
        ):
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_RESOURCE_SPIKE,
                "severity": "high",
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": f"Discovery resource spike on {rmw} under {op_id}: rss_delta_kb={rss_d}, fd_delta={fd_d}.",
            }
            v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
            return v

        # 5. Stale ghost endpoint remaining in ROS 2 graph after explicit dispose or lease expiry
        if facts.get("expect_synth_cleared_post") and (
            facts.get("post_synth_visible") or int(facts.get("post_synth_pub_count", 0)) > 0
        ):
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_STALE_GHOST,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Stale ghost endpoint remained visible in ROS 2 graph after dispose/expiry on {rmw} "
                    f"(post_synth_pub_count={facts.get('post_synth_pub_count')})."
                ),
            }
            v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
            return v

        # 6. Illegal type/entityKind match or invalid SEDP accepted into publisher graph
        if (
            int(facts.get("mismatch_matched", 0)) > 0
            or int(facts.get("mismatch_rx_count", 0)) > 0
            or (facts.get("expect_invalid_sedp_rejected") and int(facts.get("post_synth_pub_count", 0)) > 0)
        ):
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_ILLEGAL_MATCH,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": op_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Illegal discovery match or invalid SEDP endpoint accepted on {rmw} under {op_id} "
                    f"(mismatch_matched={facts.get('mismatch_matched')}, post_synth_pubs={facts.get('post_synth_pub_count')})."
                ),
            }
            v["candidate_key"] = derive_s1_disc_candidate_key(facts, v).to_dict()
            return v

        return {
            "verdict": "pass",
            "candidate_eligible": False,
            "rule_id": None,
            "target_id": target_id,
            "operator_id": op_id,
            "family": family,
            "rmw": rmw,
            "reason": "SPDP/SEDP discovery handling, ROS graph projection, and baseline health passed cleanly.",
        }


def evaluate_s1_disc_cross_rmw_differential(results: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    by_op: dict[str, list[Mapping[str, Any]]] = {}
    for entry in results:
        op = entry.get("operator_chain") or entry.get("operator_id")
        if op and "cross_rmw" not in str(op):
            by_op.setdefault(str(op), []).append(entry)

    diffs: list[dict[str, Any]] = []
    for op_id, entries in sorted(by_op.items()):
        by_rmw: dict[str, Mapping[str, Any]] = {}
        for e in entries:
            rmw = str(e.get("rmw", ""))
            if rmw and (e.get("facts") or {}).get("preconditions_passed"):
                by_rmw[rmw] = e
        if len(by_rmw) < 2:
            continue

        sigs = {}
        for rmw, e in sorted(by_rmw.items()):
            v = e["verdict"]
            sigs[rmw] = {
                "verdict": v.get("verdict"),
                "rule_id": v.get("rule_id"),
                "capsule_path": e.get("capsule_path"),
            }
        if len({(s["verdict"], s["rule_id"]) for s in sigs.values()}) > 1:
            first = next(iter(by_rmw.values()))
            diffs.append({
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_DISC_CROSS_RMW_DIFF,
                "severity": "medium",
                "target_id": first.get("target_id"),
                "operator_id": op_id,
                "family": first.get("family"),
                "rmws": sorted(by_rmw.keys()),
                "per_rmw": sigs,
                "reason": (
                    f"Cross-RMW S1 discovery differential on {op_id}: "
                    + ", ".join(f"{r}({s['verdict']}/{s['rule_id']})" for r, s in sigs.items())
                ),
            })
    return diffs


class S1DiscoveryModule:
    """Registry module (`s1.discovery`) registering SPDP/SEDP & graph targets without altering frozen S1Module."""

    id = "s1.discovery"
    execution_order = S1_DISC_EXECUTION_ORDER

    def __init__(self, *, carrier=None):
        self.targets = s1_discovery_targets()
        disc_carrier = RtpsDiscoveryCarrier() if carrier is None else carrier
        services = ExecutionServices(
            mutation_provider=S1DiscoveryMutationProvider(),
            carrier=disc_carrier,
            fact_producer=S1DiscoveryFactProducer(),
            oracle=S1DiscoveryOracle(),
        )
        self.services = {tid: services for tid in self.targets}

    def resolve_rule_lineage(self, target_id: str, rule_id: str) -> dict:
        if target_id not in self.targets:
            raise KeyError(target_id)
        target = self.targets[target_id]
        if rule_id not in target.rule_contract:
            raise KeyError(f"unknown S1 discovery rule_id {rule_id}")
        return {
            "module_id": self.id,
            "target_id": target_id,
            "rule_id": rule_id,
            "description": target.rule_contract[rule_id],
            "taxonomy": "DDS_three.S1_DISCOVERY_MATCHING_GRAPH",
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "targets": {k: v.to_dict() for k, v in self.targets.items()},
            "execution_order": list(self.execution_order),
        }


def register_s1_discovery(registry, *, carrier=None) -> S1DiscoveryModule:
    mod = S1DiscoveryModule(carrier=carrier)
    registry.register(mod)
    return mod


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    tmp.replace(path)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_s1_disc_profile(profile: Mapping[str, Any]) -> bool:
    return profile.get("schema_version") == S1_DISC_PROFILE_SCHEMA


def is_s1_disc_capsule(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S1_DISC_CAPSULE_SCHEMA


def is_s1_disc_replay_report(path: Path) -> bool:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and data.get("schema") == S1_DISC_REPLAY_SCHEMA


def build_s1_disc_plan(profile: Mapping[str, Any], *, seed: int = 0) -> list[dict[str, Any]]:
    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    operators = list(profile.get("operators") or sorted(S1_DISC_OPERATORS.keys()))
    max_inputs = profile.get("budget", {}).get("max_inputs")

    cases: list[dict[str, Any]] = []
    idx = 0
    for op_id in operators:
        op = get_s1_disc_operator(op_id)
        if op.cross_rmw and len(rmws) >= 2:
            pairs = [(rmws[0], rmws[1]), (rmws[1], rmws[0])]
        else:
            pairs = [(r, r) for r in rmws]
        for peer_rmw, sub_rmw in pairs:
            chain = f"{op.operator_id}[{peer_rmw}->{sub_rmw}]" if op.cross_rmw else op.operator_id
            cases.append({
                "case_index": idx,
                "depth": 1,
                "operator_id": op.operator_id,
                "operator_chain": chain,
                "family": op.family,
                "capabilities": list(op.capabilities),
                "target_id": op.target_id,
                "rmw": sub_rmw,
                "peer_rmw": peer_rmw,
                "mode": op.mode,
                "seed": seed,
            })
            idx += 1
            if max_inputs is not None and len(cases) >= int(max_inputs):
                return cases
    return cases


def run_s1_disc_cycle(
    output_dir: Path,
    *,
    profile: Mapping[str, Any],
    cycle_id: str,
    run_id: str,
    execute: bool = False,
    domain_id: int = 173,
    seed: int = 0,
    max_inputs: int | None = None,
    max_seconds: float | None = None,
    stop_on_candidate: bool = False,
    stop_on_anomaly: bool = False,
    resume_from: Path | None = None,
    source_manifest: Mapping[str, Any] | None = None,
    domain_pool_size: int | None = None,
    carrier=None,
) -> dict[str, Any]:
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s1_discovery(registry, carrier=carrier)

    rmws = list(profile.get("rmws") or ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
    depth1_plan = build_s1_disc_plan(profile, seed=seed)
    continuous_evolution = bool(profile.get("continuous_evolution", False))
    artifact_diet_enabled = bool(profile.get("artifact_diet", True))
    checkpoint_every = max(1, int(profile.get("checkpoint_every", 5)))
    malloc_perturb = profile.get("runtime", {}).get("malloc_perturb")
    ros_setup = str(profile.get("runtime", {}).get("ros_setup", "/opt/ros/jazzy/setup.bash"))

    profile_max = profile.get("budget", {}).get("max_inputs")
    if max_inputs is not None and int(max_inputs) <= 0 and continuous_evolution:
        effective_max: int | None = None
    else:
        effective_max = (
            int(max_inputs)
            if max_inputs is not None
            else (int(profile_max) if profile_max is not None else len(depth1_plan))
        )
    if not continuous_evolution and effective_max is not None:
        depth1_plan = depth1_plan[:effective_max]

    completed_d1: set[int] = set()
    evo_idx = 0
    executed_caps: set[str] = set()
    known_coarse_keys: set[str] = set()
    bfs = FrontierBFSScheduler(S1_BFS_PRIMITIVES, rmws, max_depth=3)
    if resume_from is not None and Path(resume_from).is_file():
        ckpt = json.loads(Path(resume_from).read_text(encoding="utf-8"))
        if ckpt.get("schema") == S1_DISC_CHECKPOINT_SCHEMA:
            completed_d1 = set(int(i) for i in ckpt.get("completed_depth1_indices", []))
            evo_idx = int(ckpt.get("next_evolution_index", 0))
            executed_caps.update(ckpt.get("covered_capabilities", []))
            known_coarse_keys.update(str(k) for k in (ckpt.get("known_coarse_keys") or []))
            bfs.load_checkpoint(ckpt.get("bfs_state"))

    rng = random.Random(int(seed) + 7717)
    if bfs.seen_count == 0:
        for _ in range(evo_idx):
            generate_s1_evolved_case(rng, evolution_index=0, rmws=rmws, seed=seed)

    ledger = UnifiedCandidateLedger(
        module_id="s1",
        run_id=run_id,
        cycle_id=cycle_id,
        profile_id=profile.get("profile_id"),
    )

    started = time.monotonic()
    executed_results: list[dict[str, Any]] = []
    stop_reason = "execute_false_planned_only" if not execute else "plan_exhausted"
    d1_done = 0
    d2_done = 0
    d3_done = 0

    def _save_ckpt(label: str) -> None:
        _atomic_json(out / "checkpoint.json", {
            "schema": S1_DISC_CHECKPOINT_SCHEMA,
            "run_id": run_id,
            "cycle_id": cycle_id,
            "profile_id": profile.get("profile_id"),
            "seed": seed,
            "status": label,
            "completed_depth1_indices": sorted(completed_d1),
            "next_evolution_index": evo_idx,
            "executed_count": len(executed_results),
            "formal_root_cause_count": ledger.formal_root_cause_count,
            "covered_capabilities": sorted(executed_caps),
            "known_coarse_keys": sorted(known_coarse_keys),
            "bfs_state": bfs.to_checkpoint(),
            "elapsed_sec": round(time.monotonic() - started, 4),
        })

    def _next_item(gidx: int) -> dict[str, Any] | None:
        nonlocal evo_idx
        for i, item in enumerate(depth1_plan):
            if i not in completed_d1:
                completed_d1.add(i)
                return {**item, "case_index": gidx}
        if continuous_evolution:
            fc = bfs.next_candidate()
            evo = generate_s1_evolved_case(
                rng,
                evolution_index=evo_idx,
                rmws=rmws,
                seed=seed,
                bfs_ops=fc.ops if fc is not None else None,
                rmw_override=fc.rmw if fc is not None else None,
                depth_override=fc.depth if fc is not None else None,
            )
            if fc is not None:
                evo["_bfs_ops"] = list(fc.ops)
            evo_idx += 1
            return {**evo, "case_index": gidx}
        return None

    if execute:
        gidx = 0
        while True:
            if effective_max is not None and len(executed_results) >= effective_max:
                stop_reason = "max_inputs_reached" if continuous_evolution else "plan_exhausted"
                break
            if max_seconds is not None and (time.monotonic() - started) >= float(max_seconds):
                stop_reason = "wall_clock_cap_reached"
                break

            item = _next_item(gidx)
            if item is None:
                stop_reason = "plan_exhausted"
                break

            target_id = item["target_id"]
            target = registry.get_target(target_id)
            services = registry.get_services(target_id)

            safe_cycle = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in cycle_id[:8]).strip("_") or "s1"
            nonce = f"{safe_cycle}_{gidx:03d}_{uuid.uuid4().hex[:6]}"
            sc_params: dict[str, Any] = {
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities", [])),
                "peer_rmw": item.get("peer_rmw", item["rmw"]),
                "nonce": nonce,
                "base_topic": f"/r2f_s1_base_{nonce}",
                "synth_topic": f"/r2f_s1_synth_{nonce}",
            }
            if "mutation_spec" in item:
                sc_params["mutation_spec"] = dict(item["mutation_spec"])

            scenario = compile_scenario(
                target, rmw=item["rmw"], arm="mutated", repeat=0, seed=seed, parameters=sc_params
            )
            safe_op = str(item.get("operator_chain", item["operator_id"])).replace(".", "_").replace("->", "_")[:48]
            case_dir = out / "cases" / f"case-{gidx:04d}-{safe_op}-{item['rmw']}"
            case_dir.mkdir(parents=True, exist_ok=True)
            case_domain = allocate_domain_in_bucket(domain_id, gidx, pool_size=domain_pool_size)

            prepared = services.mutation_provider.prepare(scenario)
            exec_ctx: dict[str, Any] = {
                "output_dir": str(case_dir),
                "rmw": item["rmw"],
                "peer_rmw": item.get("peer_rmw", item["rmw"]),
                "domain_id": case_domain,
                "ros_setup": ros_setup,
            }
            if malloc_perturb is not None:
                exec_ctx["malloc_perturb"] = malloc_perturb

            case_started = time.monotonic()
            raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
            facts = services.fact_producer.produce(raw_bundle)
            verdict = services.oracle.evaluate(scenario, facts)

            is_anomaly = verdict.get("verdict") == "anomaly"
            raw_path = Path(raw_bundle["raw_path"])
            raw_sha256 = raw_bundle["raw_sha256"]
            if artifact_diet_enabled and (not is_anomaly) and raw_path.exists() and isinstance(raw_bundle.get("raw"), Mapping):
                slim = ArtifactDiet.apply(raw_bundle["raw"], keep_full=False)
                rb = (json.dumps(slim, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
                raw_path.write_bytes(rb)
                raw_sha256 = hashlib.sha256(rb).hexdigest()
                facts["raw_sha256"] = raw_sha256

            case_elapsed = round(time.monotonic() - case_started, 4)
            campaign_elapsed = round(time.monotonic() - started, 4)
            item_depth = int(item.get("depth", 1))
            if facts.get("preconditions_passed"):
                executed_caps.update(item.get("capabilities") or [])
                if item.get("_bfs_ops"):
                    bfs.register_observation(
                        depth=item_depth,
                        ops=list(item["_bfs_ops"]),
                        is_anomaly=is_anomaly,
                        side_channel_novel=bool(facts.get("graph_errors")),
                    )

            if item_depth == 1:
                d1_done += 1
            elif item_depth == 2:
                d2_done += 1
            else:
                d3_done += 1

            capsule_path = case_dir / "capsule.json"
            capsule = {
                "schema": S1_DISC_CAPSULE_SCHEMA,
                "module_id": "s1",
                "run_id": run_id,
                "cycle_id": cycle_id,
                "case_index": gidx,
                "depth": item.get("depth", 1),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "capabilities": list(item.get("capabilities", [])),
                "rmw": item["rmw"],
                "peer_rmw": item.get("peer_rmw", item["rmw"]),
                "seed": seed,
                "original_domain_id": case_domain,
                "ros_setup": ros_setup,
                "malloc_perturb": malloc_perturb,
                "prepared": prepared,
                "original_verdict": verdict,
                "original_facts": facts,
                "raw_path": str(raw_path),
                "raw_sha256": raw_sha256,
                "source_manifest": dict(source_manifest or {}),
            }
            _atomic_json(capsule_path, capsule)

            entry = {
                "case_index": gidx,
                "depth": item.get("depth", 1),
                "target_id": target_id,
                "operator_id": item["operator_id"],
                "operator_chain": item.get("operator_chain", item["operator_id"]),
                "family": item["family"],
                "rmw": item["rmw"],
                "peer_rmw": item.get("peer_rmw", item["rmw"]),
                "domain_id": case_domain,
                "case_elapsed_sec": case_elapsed,
                "campaign_elapsed_sec": campaign_elapsed,
                "capsule_path": str(capsule_path),
                "raw_path": str(raw_path),
                "raw_sha256": raw_sha256,
                "facts": facts,
                "verdict": verdict,
            }
            executed_results.append(entry)

            if verdict.get("candidate_eligible"):
                ckey = derive_s1_disc_candidate_key(facts, verdict)
                known_coarse_keys.add(ckey.coarse_key)
                cand = {
                    "candidate_id": f"s1-{gidx:04d}-{item['operator_id']}-{item['rmw']}",
                    "module_id": "s1",
                    "target_id": target_id,
                    "operator_id": item["operator_id"],
                    "operator_chain": item.get("operator_chain", item["operator_id"]),
                    "family": item["family"],
                    "rmw": item["rmw"],
                    "rule_id": verdict["rule_id"],
                    "severity": verdict.get("severity", "medium"),
                    "candidate_eligible": True,
                    "reason": verdict["reason"],
                    "capsule_path": str(capsule_path),
                    "raw_path": str(raw_path),
                    "raw_sha256": raw_sha256,
                }
                ledger.record(cand, ckey, status="unverified", is_differential=False)
                if stop_on_candidate or stop_on_anomaly:
                    stop_reason = "candidate_found" if stop_on_candidate else "anomaly_found"
                    _save_ckpt("stopped_on_finding")
                    break

            gidx += 1
            if gidx % checkpoint_every == 0:
                _save_ckpt("running")
                _atomic_json(out / "candidate_ledger.json", ledger.to_dict())

        diffs = evaluate_s1_disc_cross_rmw_differential(executed_results)
        for d in diffs:
            dkey = make_candidate_key(
                module_id="s1",
                rmw="+".join(d["rmws"]),
                rule_id=RULE_DISC_CROSS_RMW_DIFF,
                failure_bucket=f"diff:{d['family']}:{d['operator_id']}",
                operator_chain=str(d["operator_id"]),
                msg_type="SPDP_SEDP",
                delivery_signature="cross_rmw_diff",
            )
            ledger.record(
                {
                    "candidate_id": f"s1-diff-{d['operator_id']}",
                    "module_id": "s1",
                    "target_id": d["target_id"],
                    "operator_id": d["operator_id"],
                    "family": d["family"],
                    "rmw": "+".join(d["rmws"]),
                    "rule_id": d["rule_id"],
                    "severity": "medium",
                    "candidate_eligible": True,
                    "reason": d["reason"],
                    "per_rmw": d["per_rmw"],
                },
                dkey,
                status="unverified",
                is_differential=True,
            )
        _save_ckpt("completed")
    else:
        diffs = []

    cov_caps = executed_caps if execute else {c for it in depth1_plan for c in it.get("capabilities", [])}
    taxonomy_cov = compute_taxonomy_coverage("s1", cov_caps, scope="executed" if execute else "planned")
    _atomic_json(out / "taxonomy_coverage.json", taxonomy_cov)

    ledger_dict = ledger.to_dict()
    _atomic_json(out / "candidate_ledger.json", ledger_dict)

    report = {
        "schema": "r2f.s1-discovery-cycle-report/v1",
        "module_id": "s1",
        "run_id": run_id,
        "cycle_id": cycle_id,
        "profile_id": profile.get("profile_id"),
        "execute": bool(execute),
        "continuous_evolution": continuous_evolution,
        "stop_reason": stop_reason,
        "elapsed_sec": round(time.monotonic() - started, 4),
        "budget": {
            "planned": len(depth1_plan),
            "selected": len(executed_results) if execute else len(depth1_plan),
            "actual": len(executed_results),
            "executed": sum(1 for r in executed_results if r["facts"].get("preconditions_passed")),
            "depth1_executed": d1_done,
            "depth2_executed": d2_done,
            "depth3_executed": d3_done,
        },
        "formal_root_cause_count": ledger.formal_root_cause_count,
        "differential_count": len(diffs),
        "candidate_count": ledger_dict["candidate_count"],
        "candidate_ledger_path": str(out / "candidate_ledger.json"),
        "taxonomy_coverage_path": str(out / "taxonomy_coverage.json"),
        "taxonomy_coverage": {
            "capability_coverage_pct": taxonomy_cov["capability_coverage_pct"],
            "weighted_coverage_pct": taxonomy_cov["weighted_coverage_pct"],
            "meets_80_pct_goal": taxonomy_cov["meets_80_pct_goal"],
            "meets_85_pct_goal": taxonomy_cov["meets_85_pct_goal"],
        },
        "checkpoint_path": str(out / "checkpoint.json") if execute else None,
        "results": executed_results,
        "differentials": diffs,
        "abort": None,
    }
    _atomic_json(out / "report.json", report)
    return report


def replay_s1_disc_capsule(
    capsule_path: Path,
    *,
    output_dir: Path,
    domain_id: int,
    carrier=None,
) -> dict[str, Any]:
    cap_path = Path(capsule_path).resolve()
    capsule = json.loads(cap_path.read_text(encoding="utf-8"))
    if capsule.get("schema") != S1_DISC_CAPSULE_SCHEMA:
        raise ValueError(f"unsupported S1 discovery capsule schema: {capsule.get('schema')}")

    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    registry = Registry()
    register_s1_discovery(registry, carrier=carrier)
    target_id = capsule["target_id"]
    target = registry.get_target(target_id)
    services = registry.get_services(target_id)

    saved = dict(capsule.get("prepared") or {})
    nonce = f"replay_{uuid.uuid4().hex[:8]}"
    params: dict[str, Any] = {
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "capabilities": list(capsule.get("capabilities") or []),
        "peer_rmw": capsule.get("peer_rmw", capsule["rmw"]),
        "nonce": nonce,
        "base_topic": f"/r2f_s1_base_{nonce}",
        "synth_topic": f"/r2f_s1_synth_{nonce}",
    }
    if "mutation_spec" in saved:
        params["mutation_spec"] = dict(saved["mutation_spec"])

    scenario = compile_scenario(
        target, rmw=capsule["rmw"], arm="mutated", repeat=0, seed=int(capsule.get("seed", 0)), parameters=params
    )
    prepared = services.mutation_provider.prepare(scenario)
    exec_ctx: dict[str, Any] = {
        "output_dir": str(out),
        "rmw": capsule["rmw"],
        "peer_rmw": capsule.get("peer_rmw", capsule["rmw"]),
        "domain_id": int(domain_id),
        "ros_setup": capsule.get("ros_setup", "/opt/ros/jazzy/setup.bash"),
    }
    if capsule.get("malloc_perturb") is not None:
        exec_ctx["malloc_perturb"] = capsule["malloc_perturb"]

    raw_bundle = services.carrier.apply(scenario, prepared, execution=exec_ctx)
    facts = services.fact_producer.produce(raw_bundle)
    verdict = services.oracle.evaluate(scenario, facts)

    orig_v = capsule["original_verdict"]
    matches = verdict.get("verdict") == orig_v.get("verdict") and verdict.get("rule_id") == orig_v.get("rule_id")
    real_exec = bool(facts.get("preconditions_passed"))
    status = "pass" if (real_exec and matches) else "fail_divergence"

    report_path = out / "replay-report.json"
    report = {
        "schema": S1_DISC_REPLAY_SCHEMA,
        "status": status,
        "capsule_path": str(cap_path),
        "capsule_sha256": _sha256_file(cap_path),
        "target_id": target_id,
        "operator_id": capsule["operator_id"],
        "operator_chain": capsule.get("operator_chain", capsule["operator_id"]),
        "family": capsule["family"],
        "rmw": capsule["rmw"],
        "original_domain_id": capsule.get("original_domain_id"),
        "replay_domain_id": int(domain_id),
        "fresh_domain": int(domain_id) != capsule.get("original_domain_id"),
        "real_ros_execution": real_exec,
        "comparison_matches_original": matches,
        "original_verdict": orig_v,
        "replay_verdict": verdict,
        "replay_facts": facts,
        "raw_path": raw_bundle["raw_path"],
        "raw_sha256": raw_bundle["raw_sha256"],
        "report_path": str(report_path),
    }
    _atomic_json(report_path, report)
    return report


def audit_s1_disc_replay(report_path: Path) -> dict[str, Any]:
    rp = Path(report_path).resolve()
    data = json.loads(rp.read_text(encoding="utf-8"))
    errors: list[str] = []
    if data.get("schema") != S1_DISC_REPLAY_SCHEMA:
        errors.append("unexpected schema")
    if data.get("status") != "pass":
        errors.append(f"replay status is {data.get('status')}")
    if not data.get("real_ros_execution"):
        errors.append("real_ros_execution is false")
    if not data.get("comparison_matches_original"):
        errors.append("comparison_matches_original is false")
    raw_path = Path(data.get("raw_path", ""))
    if not raw_path.exists():
        errors.append("raw_path missing")
    elif _sha256_file(raw_path) != data.get("raw_sha256"):
        errors.append("raw_sha256 mismatch")
    cap_path = Path(data.get("capsule_path", ""))
    if not cap_path.exists():
        errors.append("capsule_path missing")
    elif _sha256_file(cap_path) != data.get("capsule_sha256"):
        errors.append("capsule_sha256 mismatch")
    return {
        "schema": "r2f.s1-discovery-replay-audit/v1",
        "report_path": str(rp),
        "valid": len(errors) == 0,
        "errors": errors,
        "operator_id": data.get("operator_id"),
        "operator_chain": data.get("operator_chain"),
        "rmw": data.get("rmw"),
        "rule_id": (data.get("replay_verdict") or {}).get("rule_id"),
        "coarse_key": ((data.get("replay_verdict") or {}).get("candidate_key") or {}).get("coarse_key"),
        "replay_domain_id": data.get("replay_domain_id"),
        "fresh_domain": data.get("fresh_domain"),
    }
