"""Structured DDS_three taxonomy prior catalog and coverage ledger for r2f.

Grounds S1_DISCOVERY_MATCHING_GRAPH and S5_WIRE_CDR_PAYLOAD fuzzing in the
196-bug three-level DDS semantic taxonomy (L0 -> L2 -> L3 -> capability items).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class TaxonomyCapability:
    capability_id: str
    family_id: str
    description: str
    blackbox_public: bool = True


@dataclass(frozen=True)
class TaxonomyFamily:
    family_id: str
    l0_group: str
    l2_module: str
    title: str
    historical_bug_count: int
    capabilities: tuple[TaxonomyCapability, ...]


S5_FAMILIES: tuple[TaxonomyFamily, ...] = (
    TaxonomyFamily(
        family_id="S5.B1",
        l0_group="L0_XTYPES_DATA_REPRESENTATION",
        l2_module="S5_WIRE_CDR_PAYLOAD",
        title="CDR/XCDR byte layout, endianness, encapsulation & alignment padding",
        historical_bug_count=10,
        capabilities=(
            TaxonomyCapability("S5.B1.encap_cdr_be", "S5.B1", "CDR_BE valid and endian-mismatched encapsulation"),
            TaxonomyCapability("S5.B1.encap_xcdr2", "S5.B1", "XCDR2_LE/BE encapsulation header switching"),
            TaxonomyCapability("S5.B1.encap_dcdr2_plcdr2", "S5.B1", "Delimited D_CDR2 & ParameterList PL_CDR2 headers"),
            TaxonomyCapability("S5.B1.encap_unknown", "S5.B1", "Unknown/reserved encapsulation identifier handling"),
            TaxonomyCapability("S5.B1.alignment_padding", "S5.B1", "4B/8B field alignment and encapsulation padding options"),
            TaxonomyCapability("S5.B1.cross_rmw_roundtrip", "S5.B1", "Fast DDS <-> Cyclone DDS positive wire interop round-trip"),
        ),
    ),
    TaxonomyFamily(
        family_id="S5.B2",
        l0_group="L0_XTYPES_DATA_REPRESENTATION",
        l2_module="S5_WIRE_CDR_PAYLOAD",
        title="Serialized size, length/bounds, bounded strings/sequences & truncation",
        historical_bug_count=26,
        capabilities=(
            TaxonomyCapability("S5.B2.str_len_edge", "S5.B2", "String declared length 0, 1, len+1 boundary edges"),
            TaxonomyCapability("S5.B2.str_len_overflow", "S5.B2", "String length 256, 0x7FFFFFFF, 0xFFFFFFFF wraparound"),
            TaxonomyCapability("S5.B2.bounded_string", "S5.B2", "Bounded string<=N (255/256) bound+1 and huge length tampering"),
            TaxonomyCapability("S5.B2.seq_len_overflow", "S5.B2", "Unbounded sequence length overflow (0x7FFFFFFF/0xFFFFFFFF)"),
            TaxonomyCapability("S5.B2.bounded_sequence", "S5.B2", "Bounded sequence[<=N] (float64/struct) bound+1 & overflow"),
            TaxonomyCapability("S5.B2.nested_struct_seq", "S5.B2", "Multi-level nested struct/sequence/map inner length tampering"),
            TaxonomyCapability("S5.B2.dheader_emheader_bounds", "S5.B2", "XCDR2 DHEADER/EMHEADER declared length out-of-bounds"),
            TaxonomyCapability("S5.B2.payload_truncation", "S5.B2", "Truncated encapsulation/header/nested body short buffers"),
        ),
    ),
    TaxonomyFamily(
        family_id="S5.B3",
        l0_group="L0_XTYPES_DATA_REPRESENTATION",
        l2_module="S5_WIRE_CDR_PAYLOAD",
        title="Primitive normalization (bool, string NUL, float64 NaN/Inf, wstring)",
        historical_bug_count=4,
        capabilities=(
            TaxonomyCapability("S5.B3.bool_non_canonical", "S5.B3", "Non-0/1 CDR bool bytes (0x02, 0xFF) flat & nested"),
            TaxonomyCapability("S5.B3.string_nul", "S5.B3", "Missing trailing NUL and embedded interior NUL bytes"),
            TaxonomyCapability("S5.B3.float_special", "S5.B3", "IEEE-754 signaling NaN, +/-Inf, subnormal float64"),
            TaxonomyCapability("S5.B3.wstring_encoding", "S5.B3", "UTF-16/UTF-32 wstring odd length & invalid surrogate pairs"),
        ),
    ),
    TaxonomyFamily(
        family_id="S5.B4",
        l0_group="L0_XTYPES_DATA_REPRESENTATION",
        l2_module="S5_WIRE_CDR_PAYLOAD",
        title="Key-only CDR, DATA K/D flags & inline QoS PID_KEY_HASH",
        historical_bug_count=3,
        capabilities=(
            TaxonomyCapability("S5.B4.key_flag_malformed", "S5.B4", "RTPS DATA K-only truncated & illegal D|K simultaneous flags"),
            TaxonomyCapability("S5.B4.inline_qos_key_hash", "S5.B4", "Inline QoS PID_KEY_HASH / PID_STATUS_INFO / octetsToInlineQos tampering"),
            TaxonomyCapability("S5.B4.keyed_topic_cdr", "S5.B4", "@key topic key-only disposal/unregister & key field truncation"),
        ),
    ),
    TaxonomyFamily(
        family_id="S5.B5",
        l0_group="L0_XTYPES_DATA_REPRESENTATION",
        l2_module="S5_WIRE_CDR_PAYLOAD",
        title="Payload ownership, DATA_FRAG reassembly state machine & pool exhaustion",
        historical_bug_count=2,
        capabilities=(
            TaxonomyCapability("S5.B5.frag_bounds_overflow", "S5.B5", "DATA_FRAG huge sampleSize & fragmentStartingNum/count overflow"),
            TaxonomyCapability("S5.B5.frag_size_zero", "S5.B5", "DATA_FRAG fragmentSize=0 division/loop guard"),
            TaxonomyCapability("S5.B5.frag_reorder_dup_gap", "S5.B5", "Out-of-order, duplicate & missing-tail DATA_FRAG reassembly"),
            TaxonomyCapability("S5.B5.frag_conflict_overlap", "S5.B5", "Conflicting sampleSize, overlapping offsets & DATA+DATA_FRAG same SN"),
            TaxonomyCapability("S5.B5.frag_pool_exhaustion", "S5.B5", "Persistent subscriber multi-SN incomplete DATA_FRAG pool exhaustion burst"),
            TaxonomyCapability("S5.B5.frag_valid_control", "S5.B5", "Valid multi-fragment DATA_FRAG positive reassembly control"),
        ),
    ),
)

S1_FAMILIES: tuple[TaxonomyFamily, ...] = (
    TaxonomyFamily(
        family_id="S1.B1",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S1_DISCOVERY_MATCHING_GRAPH",
        title="Participant discovery update, lease, profile & identity uniqueness",
        historical_bug_count=6,
        capabilities=(
            TaxonomyCapability("S1.B1.spdp_guid_uniqueness", "S1.B1", "SPDP participant GUID uniqueness & duplicate/zero identity handling"),
            TaxonomyCapability("S1.B1.spdp_lease_boundary", "S1.B1", "SPDP PID_PARTICIPANT_LEASE_DURATION zero/short/boundary expiry"),
            TaxonomyCapability("S1.B1.spdp_version_vendor_builtin", "S1.B1", "SPDP protocol version, vendor ID & builtin endpoint set validation"),
            TaxonomyCapability("S1.B1.spdp_param_list_framing", "S1.B1", "SPDP PL_CDR parameter length, alignment & sentinel validation"),
            TaxonomyCapability("S1.B1.pdp_announce_dispose_churn", "S1.B1", "Remote participant announce/dispose churn & proxy state cleanup"),
            TaxonomyCapability("S1.B1.discovery_profile_transport", "S1.B1", "Unicast/multicast discovery profile & locator propagation"),
        ),
    ),
    TaxonomyFamily(
        family_id="S1.B3",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S1_DISCOVERY_MATCHING_GRAPH",
        title="Endpoint graph projection, PDP/EDP ordering, QoS/CFT predicates & cross-RMW discovery",
        historical_bug_count=8,
        capabilities=(
            TaxonomyCapability("S1.B3.pdp_edp_ordering_race", "S1.B3", "Out-of-order SEDP before SPDP and SPDP-dispose during SEDP assignment"),
            TaxonomyCapability("S1.B3.sedp_topic_type_bounds", "S1.B3", "SEDP topic/type/entity string length, encoding & NUL boundary handling"),
            TaxonomyCapability("S1.B3.graph_projection_reconciliation", "S1.B3", "ROS graph API projection & post-dispose stale entity cleanup"),
            TaxonomyCapability("S1.B3.sedp_qos_predicate_bounds", "S1.B3", "SEDP reliability/durability/ownership QoS enum & matching predicates"),
            TaxonomyCapability("S1.B3.sedp_wire_cft_property", "S1.B3", "SEDP wire PID_CONTENT_FILTER_PROPERTY expression & parameter bounds"),
            TaxonomyCapability("S1.B3.api_cft_predicate_transition", "S1.B3", "Public API Content-Filtered Topic boundary & state transitions"),
            TaxonomyCapability("S1.B3.cross_participant_scoped_lookup", "S1.B3", "Multi-participant scoped topic lookup & endpoint count consistency"),
            TaxonomyCapability("S1.B3.cross_rmw_discovery_matching", "S1.B3", "Fast DDS <-> Cyclone DDS cross-RMW discovery & QoS matching"),
        ),
    ),
    TaxonomyFamily(
        family_id="S1.B4",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S1_DISCOVERY_MATCHING_GRAPH",
        title="Discovery precondition & namespace/type boundary handling",
        historical_bug_count=1,
        capabilities=(
            TaxonomyCapability("S1.B4.readiness_barrier_precondition", "S1.B4", "Discovery port & baseline match readiness precondition gating"),
            TaxonomyCapability("S1.B4.namespace_type_boundary", "S1.B4", "Namespace qualification & topic-type mismatch rejection boundary"),
        ),
    ),
)

S3_FAMILIES: tuple[TaxonomyFamily, ...] = (
    TaxonomyFamily(
        family_id="S3.B1",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S3_RTPS_DELIVERY_TEMPORAL",
        title="RTPS reliable ACK/retransmit, HEARTBEAT, GAP, ACKNACK & NACK_FRAG state machines",
        historical_bug_count=7,
        capabilities=(
            TaxonomyCapability("S3.B1.heartbeat_bounds", "S3.B1", "HEARTBEAT firstSN>lastSN, huge/negative SN, count wraparound"),
            TaxonomyCapability("S3.B1.heartbeat_flags_storm", "S3.B1", "HEARTBEAT F=0 forced ACKNACK storm & flag combinations"),
            TaxonomyCapability("S3.B1.acknack_bitmap_bounds", "S3.B1", "Writer-targeted ACKNACK numBits=0/256/257/0xFFFFFFFF & truncated bitmap"),
            TaxonomyCapability("S3.B1.acknack_retransmit_storm", "S3.B1", "Writer-targeted repeated ACKNACK retransmit amplification & state pressure"),
            TaxonomyCapability("S3.B1.nack_frag_malformed", "S3.B1", "Writer-targeted NACK_FRAG malformed fragmentNumberState bitmap & SN bounds"),
            TaxonomyCapability("S3.B1.gap_eviction_corrupt", "S3.B1", "Reader-targeted GAP invalid range, negative base & future-SN eviction"),
            TaxonomyCapability("S3.B1.heartbeat_frag_mismatch", "S3.B1", "Reader-targeted HEARTBEAT_FRAG lastFragmentNum 0/0xFFFFFFFF & mismatch"),
        ),
    ),
    TaxonomyFamily(
        family_id="S3.B2",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S3_RTPS_DELIVERY_TEMPORAL",
        title="Sample visibility, duplicates, reordering & TRANSIENT_LOCAL late joiner",
        historical_bug_count=1,
        capabilities=(
            TaxonomyCapability("S3.B2.late_joiner_transient_local", "S3.B2", "TRANSIENT_LOCAL late-joiner history visibility under control perturbation"),
            TaxonomyCapability("S3.B2.dup_reorder_visibility", "S3.B2", "Duplicate/out-of-order & spoofed INFO_TS sample visibility"),
        ),
    ),
    TaxonomyFamily(
        family_id="S3.B3",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S3_RTPS_DELIVERY_TEMPORAL",
        title="Liveliness, Deadline & Lifespan timers and QoS event callbacks",
        historical_bug_count=5,
        capabilities=(
            TaxonomyCapability("S3.B3.deadline_qos_callback", "S3.B3", "Requested/offered deadline missed callbacks under tight bounds"),
            TaxonomyCapability("S3.B3.liveliness_lease_callback", "S3.B3", "AUTOMATIC & MANUAL_BY_TOPIC liveliness lease expiry & callbacks"),
            TaxonomyCapability("S3.B3.heartbeat_liveliness_spoof", "S3.B3", "HEARTBEAT(L=1) spoofed liveliness assertion timing perturbation"),
            TaxonomyCapability("S3.B3.lifespan_expiry_info_ts", "S3.B3", "Lifespan expiry with extreme past/future/invalid INFO_TS timestamps"),
        ),
    ),
    TaxonomyFamily(
        family_id="S3.B4",
        l0_group="L0_DDSI_RTPS_INTEROP",
        l2_module="S3_RTPS_DELIVERY_TEMPORAL",
        title="Runtime history, cache eviction, backpressure & fragmented sample history",
        historical_bug_count=7,
        capabilities=(
            TaxonomyCapability("S3.B4.keep_last_depth1_eviction", "S3.B4", "KEEP_LAST(depth=1) rapid overwrite with GAP/DATA_FRAG eviction"),
            TaxonomyCapability("S3.B4.keep_all_backpressure", "S3.B4", "KEEP_ALL RELIABLE history saturation & writer/reader backpressure"),
            TaxonomyCapability("S3.B4.frag_gap_history_consistency", "S3.B4", "Incomplete DATA_FRAG followed by GAP + HEARTBEAT firstSN advance"),
        ),
    ),
)

S8_FAMILIES: tuple[TaxonomyFamily, ...] = (
    TaxonomyFamily(
        family_id="S8.B1",
        l0_group="L0_DCPS_API_QOS",
        l2_module="S8_ENTITY_API_LIFECYCLE_STATUS",
        title="Entity lifecycle transitions, cleanup/recreate & inflight traffic safety",
        historical_bug_count=3,
        capabilities=(
            TaxonomyCapability(
                "S8.B1.lifecycle_transition_churn",
                "S8.B1",
                "External /change_state lifecycle configure/activate/deactivate/cleanup entity churn",
            ),
            TaxonomyCapability(
                "S8.B1.inflight_traffic_during_cleanup_recreate",
                "S8.B1",
                "Concurrent external traffic during target cleanup & same-topic QoS recreation",
            ),
        ),
    ),
    TaxonomyFamily(
        family_id="S8.B2",
        l0_group="L0_DCPS_API_QOS",
        l2_module="S8_ENTITY_API_LIFECYCLE_STATUS",
        title="Listener & status event callback dispatch, count conservation & executor concurrency",
        historical_bug_count=19,
        capabilities=(
            TaxonomyCapability(
                "S8.B2.peer_churn_matched_count_conservation",
                "S8.B2",
                "External multi-peer join/leave churn & Matched callback current_count zero-conservation",
            ),
            TaxonomyCapability(
                "S8.B2.incompatible_qos_and_type_event_storm",
                "S8.B2",
                "External incompatible QoS & conflicting topic-type endpoint burst on EventCallbacks",
            ),
            TaxonomyCapability(
                "S8.B2.deadline_liveliness_msglost_event_race",
                "S8.B2",
                "Concurrent external stall, sequence gap & lease drop racing deadline/liveliness/message_lost callbacks",
            ),
            TaxonomyCapability(
                "S8.B2.single_threaded_executor_callback_ordering",
                "S8.B2",
                "SingleThreadedExecutor data callback & multi-event status callback dispatch consistency",
            ),
            TaxonomyCapability(
                "S8.B2.multithreaded_executor_reentrant_dispatch",
                "S8.B2",
                "MultiThreadedExecutor + ReentrantCallbackGroup external burst & lifecycle transition race",
            ),
            TaxonomyCapability(
                "S8.B2.events_executor_queue_dispatch",
                "S8.B2",
                "ROS 2 Jazzy C++ EventsExecutor event-queue dispatch under external discovery/message/service burst",
            ),
        ),
    ),
    TaxonomyFamily(
        family_id="S8.B3",
        l0_group="L0_DCPS_API_QOS",
        l2_module="S8_ENTITY_API_LIFECYCLE_STATUS",
        title="WaitSet & EventHandle wake bursts, timeout edges & entity teardown concurrency",
        historical_bug_count=3,
        capabilities=(
            TaxonomyCapability(
                "S8.B3.waitset_multi_entity_wake_storm",
                "S8.B3",
                "Target WaitSet polling Topic/Service/EventHandle under concurrent external wake burst & timeout edges",
            ),
            TaxonomyCapability(
                "S8.B3.waitset_cleanup_race_on_remote_trigger",
                "S8.B3",
                "External lifecycle entity teardown racing remote packet wakeup on WaitSet",
            ),
        ),
    ),
    TaxonomyFamily(
        family_id="S8.B4",
        l0_group="L0_DCPS_API_QOS",
        l2_module="S8_ENTITY_API_LIFECYCLE_STATUS",
        title="SampleInfo wire timestamps, Action/Service session state machines & dynamic filter error hygiene",
        historical_bug_count=9,
        capabilities=(
            TaxonomyCapability(
                "S8.B4.wire_edge_timestamp_sample_info",
                "S8.B4",
                "External RTPS INFO_TS boundary/invalid timestamps driving take_with_info & MessageInfo parsing",
            ),
            TaxonomyCapability(
                "S8.B4.action_goal_cancel_result_race",
                "S8.B4",
                "External ActionClient concurrent SendGoal + CancelGoal + GetResult state-machine race",
            ),
            TaxonomyCapability(
                "S8.B4.service_flood_abrupt_client_drop",
                "S8.B4",
                "Target ServiceServer (+ introspection) under external request burst & abrupt client teardown",
            ),
            TaxonomyCapability(
                "S8.B4.external_filter_reconfig_hygiene",
                "S8.B4",
                "External service-driven dynamic content-filter update transactional rollback & error-state hygiene",
            ),
        ),
    ),
    TaxonomyFamily(
        family_id="S8.B5",
        l0_group="L0_DCPS_API_QOS",
        l2_module="S8_ENTITY_API_LIFECYCLE_STATUS",
        title="Multi-peer discovery/data teardown UAF & balanced churn FD/memory hygiene",
        historical_bug_count=1,
        capabilities=(
            TaxonomyCapability(
                "S8.B5.multi_peer_discovery_data_cleanup_uaf",
                "S8.B5",
                "External multi-peer discovery churn + high-rate sample stream racing target entity recreation",
            ),
            TaxonomyCapability(
                "S8.B5.balanced_churn_fd_memory_hygiene",
                "S8.B5",
                "Symmetric multi-round external connect/request/cancel/disconnect FD & RSS leak conservation",
            ),
        ),
    ),
)

TAXONOMY_BY_MODULE: dict[str, tuple[TaxonomyFamily, ...]] = {
    "s5": S5_FAMILIES,
    "s1": S1_FAMILIES,
    "s3": S3_FAMILIES,
    "s8": S8_FAMILIES,
}

ALL_DDS_THREE_L2_BUG_COUNTS: dict[str, int] = {
    "s5": 45,  # S5_WIRE_CDR_PAYLOAD
    "s8": 35,  # S8_ENTITY_API_LIFECYCLE_STATUS
    "s4": 32,  # S4_TYPE_SCHEMA_XTYPES
    "s6": 23,  # S6_TRANSPORT_LOCATOR_REACHABILITY
    "s3": 20,  # S3_RTPS_DELIVERY_TEMPORAL
    "s2": 19,  # S2_QOS_POLICY_HISTORY_RESOURCE
    "s1": 15,  # S1_DISCOVERY_MATCHING_GRAPH
    "s7": 7,   # S7_SECURITY_POLICY_CRYPTO
}
ACTIVE_FOUR_MODULES: tuple[str, ...] = ("s1", "s3", "s5", "s8")


def list_capabilities(module_id: str) -> dict[str, TaxonomyCapability]:
    """Return mapping of capability_id -> TaxonomyCapability for module_id ('s1' or 's5')."""
    families = TAXONOMY_BY_MODULE[module_id]
    return {cap.capability_id: cap for fam in families for cap in fam.capabilities}


def compute_taxonomy_coverage(
    module_id: str,
    covered_capabilities: Iterable[str],
    *,
    scope: str = "executed",
    notes: str | None = None,
) -> dict[str, Any]:
    """Compute auditable DDS_three L3 & capability coverage report for a module."""
    if module_id not in TAXONOMY_BY_MODULE:
        raise KeyError(f"unsupported taxonomy module_id: {module_id}")

    families = TAXONOMY_BY_MODULE[module_id]
    all_caps = list_capabilities(module_id)
    covered_set = {cap for cap in covered_capabilities if cap in all_caps}

    family_reports: dict[str, dict[str, Any]] = {}
    total_bugs = sum(f.historical_bug_count for f in families)
    weighted_covered_bugs = 0.0

    for fam in families:
        fam_cap_ids = [c.capability_id for c in fam.capabilities]
        fam_covered = [cid for cid in fam_cap_ids if cid in covered_set]
        fam_missing = [cid for cid in fam_cap_ids if cid not in covered_set]
        ratio = (len(fam_covered) / len(fam_cap_ids)) if fam_cap_ids else 0.0
        weighted_covered_bugs += fam.historical_bug_count * ratio
        family_reports[fam.family_id] = {
            "title": fam.title,
            "historical_bug_count": fam.historical_bug_count,
            "total_capabilities": len(fam_cap_ids),
            "covered_count": len(fam_covered),
            "coverage_pct": round(ratio * 100.0, 2),
            "covered": fam_covered,
            "missing": fam_missing,
        }

    total_caps = len(all_caps)
    covered_count = len(covered_set)
    cap_pct = round((covered_count / total_caps) * 100.0, 2) if total_caps else 0.0
    weighted_pct = round((weighted_covered_bugs / total_bugs) * 100.0, 2) if total_bugs else 0.0

    return {
        "schema": "r2f.taxonomy-coverage/v1",
        "module_id": module_id,
        "l0_group": families[0].l0_group,
        "l2_module": families[0].l2_module,
        "scope": scope,
        "total_capabilities": total_caps,
        "covered_capabilities": covered_count,
        "capability_coverage_pct": cap_pct,
        "weighted_coverage_pct": weighted_pct,
        "meets_80_pct_goal": cap_pct >= 80.0 and weighted_pct >= 80.0,
        "meets_85_pct_goal": cap_pct >= 85.0 and weighted_pct >= 85.0,
        "families": family_reports,
        "notes": notes,
    }


def infer_s1_capabilities(
    profile: Mapping[str, Any] | None = None,
    *,
    include_registered_catalog: bool = False,
) -> set[str]:
    """Infer covered S1 taxonomy capabilities from a profile or the registered S1 catalog."""
    if include_registered_catalog:
        return set(list_capabilities("s1").keys())

    caps: set[str] = set()
    if not profile:
        return caps

    caps.add("S1.B4.readiness_barrier_precondition")
    target_ids = set(profile.get("target_ids") or [])
    ops = set(profile.get("operator_whitelist") or [])
    rmws = list(profile.get("rmws") or [])
    surfaces = set(profile.get("surfaces") or [])

    if "discovery.participant_identity.fuzz_v1" in target_ids or any("participant" in o for o in ops):
        caps.update({"S1.B1.pdp_announce_dispose_churn", "S1.B1.spdp_guid_uniqueness"})
    if "discovery.participant_lease.fuzz_v1" in target_ids or any("lease" in o for o in ops):
        caps.add("S1.B1.spdp_lease_boundary")
    if "discovery.profile_behavior.fuzz_v1" in target_ids or any("profile" in o or "transport" in o for o in ops):
        caps.add("S1.B1.discovery_profile_transport")
    if "discovery.endpoint_projection.fuzz_v1" in target_ids or "discovery.endpoint_topology.fuzz_v1" in target_ids:
        caps.update({"S1.B3.graph_projection_reconciliation", "S1.B3.cross_participant_scoped_lookup"})
    if "discovery.matching_qos.fuzz_v1" in target_ids or any("qos" in o or "deadline" in o or "liveliness" in o for o in ops):
        caps.add("S1.B3.sedp_qos_predicate_bounds")
    if any("filter" in o for o in ops) or "topology_search" in profile:
        caps.add("S1.B3.api_cft_predicate_transition")
    if any("namespace" in o or "type" in o for o in ops) or any("namespace" in s for s in surfaces):
        caps.add("S1.B4.namespace_type_boundary")
    if profile.get("cross_rmw_pairs") or (len(set(rmws)) >= 2 and profile.get("cross_rmw_discovery")):
        caps.add("S1.B3.cross_rmw_discovery_matching")
    return caps


def compute_global_taxonomy_rollup(
    module_reports: Mapping[str, Mapping[str, Any]],
    *,
    scope: str = "executed",
) -> dict[str, Any]:
    """Compute unified 4-module (115 bugs) and full 8-module DDS_three (196 bugs) rollup."""
    total_196 = sum(ALL_DDS_THREE_L2_BUG_COUNTS.values())
    active_115 = sum(ALL_DDS_THREE_L2_BUG_COUNTS[m] for m in ACTIVE_FOUR_MODULES)

    active_modules: dict[str, dict[str, Any]] = {}
    sum_weighted_bugs = 0.0
    sum_total_caps = 0
    sum_covered_caps = 0

    for mid in ACTIVE_FOUR_MODULES:
        bug_count = ALL_DDS_THREE_L2_BUG_COUNTS[mid]
        total_caps = len(list_capabilities(mid))
        rep = module_reports.get(mid)
        if rep is not None:
            cov_caps = int(rep.get("covered_capabilities", 0))
            cap_pct = float(rep.get("capability_coverage_pct", 0.0))
            w_pct = float(rep.get("weighted_coverage_pct", 0.0))
        else:
            cov_caps = 0
            cap_pct = 0.0
            w_pct = 0.0
        w_bugs = round(bug_count * (w_pct / 100.0), 4)
        sum_weighted_bugs += w_bugs
        sum_total_caps += total_caps
        sum_covered_caps += cov_caps
        active_modules[mid] = {
            "module_id": mid,
            "l2_module": TAXONOMY_BY_MODULE[mid][0].l2_module,
            "historical_bug_count": bug_count,
            "total_capabilities": total_caps,
            "covered_capabilities": cov_caps,
            "capability_coverage_pct": round(cap_pct, 2),
            "weighted_coverage_pct": round(w_pct, 2),
            "weighted_covered_bugs": round(w_bugs, 2),
        }

    unimplemented = {
        mid: cnt
        for mid, cnt in ALL_DDS_THREE_L2_BUG_COUNTS.items()
        if mid not in ACTIVE_FOUR_MODULES
    }

    return {
        "schema": "r2f.global-taxonomy-rollup/v1",
        "scope": scope,
        "active_module_ids": list(ACTIVE_FOUR_MODULES),
        "active_modules": active_modules,
        "active_4module_summary": {
            "historical_bug_denominator": active_115,
            "weighted_covered_bugs": round(sum_weighted_bugs, 2),
            "weighted_coverage_pct": round((sum_weighted_bugs / active_115) * 100.0, 2) if active_115 else 0.0,
            "total_capabilities": sum_total_caps,
            "covered_capabilities": sum_covered_caps,
            "capability_coverage_pct": round((sum_covered_caps / sum_total_caps) * 100.0, 2) if sum_total_caps else 0.0,
            "all_modules_at_least_80_pct": all(
                active_modules[m]["capability_coverage_pct"] >= 80.0
                and active_modules[m]["weighted_coverage_pct"] >= 80.0
                for m in ACTIVE_FOUR_MODULES
            ),
        },
        "full_dds_three_8module_summary": {
            "total_historical_bug_denominator": total_196,
            "implemented_module_bug_denominator": active_115,
            "implemented_share_of_total_pct": round((active_115 / total_196) * 100.0, 2) if total_196 else 0.0,
            "weighted_covered_bugs": round(sum_weighted_bugs, 2),
            "global_weighted_coverage_of_196_pct": round((sum_weighted_bugs / total_196) * 100.0, 2) if total_196 else 0.0,
            "unimplemented_modules": unimplemented,
        },
    }
