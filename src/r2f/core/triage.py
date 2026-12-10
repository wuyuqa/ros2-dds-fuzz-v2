"""Cross-RMW & cross-variant global root-cause aggregation for offline/post-run triage.

Implements the conservative root-cause deduplication layer (Issue 11) on top of
single-module / single-RMW ``UnifiedCandidateLedger`` formal groups without
dropping or mutating any raw ``formal_candidates`` record.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence


GLOBAL_ROOT_CAUSE_SCHEMA = "r2f.global-root-cause-summary/v1"

_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "none": 0,
}

# Cross-RMW exact bucket rules where both Fast DDS and Cyclone DDS share the
# exact same ROS 2 / RMW / rcl / rosidl / DDS-spec root cause.
_CROSS_RMW_EXACT_BUCKETS: dict[tuple[str, str], str] = {
    ("s4", "sedp_conflicting_rihs01_type_hash_false_match"): "sedp_conflicting_rihs01_type_hash_false_match",
    ("s4", "cross_rmw_get_type_description_rpc_framing_incompatible"): "cross_rmw_get_type_description_rpc_framing_incompatible",
    ("s4", "rcl_get_type_description_unreset_rcutils_error_overwrite"): "rcl_get_type_description_unreset_rcutils_error_overwrite",
    ("s4", "get_type_description_ignores_mismatched_or_invalid_type_name"): "get_type_description_ignores_mismatched_or_invalid_type_name",
    ("s5", "corrupt:bounded_sequence_exceeded"): "bounded_idl_limit_bypass",
    ("s5", "corrupt:bounded_string_exceeded"): "bounded_idl_limit_bypass",
    ("s5", "malformed:non_canonical_bool"): "malformed:non_canonical_bool",
    ("s5", "malformed:embedded_nul_truncated"): "malformed:embedded_nul_truncated",
}


def _canonical_root_cause_bucket(
    module_id: str,
    rmw: str,
    rule_id: str,
    failure_bucket: str,
) -> tuple[str, str]:
    """Map ``(module_id, rmw, rule_id, failure_bucket)`` to ``(scope_tag, canonical_bucket)``.

    Conservative by design:
      - Only merges across RMWs (`scope_tag == "cross_rmw"`) for proven shared
        ROS 2 / rosidl / rclpy / spec-level root causes.
      - Only merges same-RMW sub-buckets (`scope_tag == rmw`) for proven
        same-mechanism variant families.
      - Everything else stays strictly isolated by ``(module_id, rmw, rule_id, failure_bucket)``.
    """
    mod = str(module_id or "unknown").lower()
    rmw_s = str(rmw or "unknown")
    rule_s = str(rule_id or "unknown")
    bucket = str(failure_bucket or "unknown")

    # 1. Proven cross-RMW exact matches
    exact = _CROSS_RMW_EXACT_BUCKETS.get((mod, bucket))
    if exact is not None:
        return "cross_rmw", exact

    # 2. Proven cross-RMW prefix families
    if mod == "s6" and bucket.startswith("localhost_discovery_range_accepts_remote_lan"):
        return "cross_rmw", "localhost_discovery_range_cross_netns_bypass"

    if mod == "s8" and bucket.startswith("event_handler_invalid_handle:"):
        return "cross_rmw", "event_handler_invalid_handle"

    # 3. Proven single-RMW variant sub-bucket families
    if mod == "s2" and rmw_s == "rmw_fastrtps_cpp" and bucket.startswith("sedp_rxo_unvalidated_false_match:"):
        return rmw_s, "sedp_rxo_unvalidated_false_match"

    if mod == "s5" and rmw_s == "rmw_cyclonedds_cpp" and rule_s == "wire.malformed_payload_accepted":
        if (
            bucket in ("malformed:fabricated_empty_string", "malformed:xcdr2_encap_accepted")
            or bucket.startswith("malformed:complex_corrupt_accepted:")
        ):
            return rmw_s, "cyclone_serdata_deser_error_swallowed"

    if mod == "s5" and rmw_s == "rmw_fastrtps_cpp" and rule_s == "wire.malformed_payload_accepted":
        if bucket in ("malformed:missing_nul_string", "malformed:fabricated_empty_string"):
            return rmw_s, "fastdds_string_nul_or_zero_len_accepted"

    # 4. Default: strictly keep isolated by (rmw, failure_bucket)
    return rmw_s, bucket


def _pick_higher_severity(a: str, b: str) -> str:
    ra = _SEVERITY_RANK.get(str(a or "none").lower(), 0)
    rb = _SEVERITY_RANK.get(str(b or "none").lower(), 0)
    return a if ra >= rb else b


def _extract_capsule_path(entry: Mapping[str, Any]) -> str | None:
    cap = entry.get("capsule_path") or entry.get("representative_capsule_path")
    return str(cap) if cap else None


def aggregate_global_root_causes(
    formal_candidates: Sequence[Mapping[str, Any]],
    *,
    campaign_id: str | None = None,
    profile_id: str | None = None,
) -> dict[str, Any]:
    """Aggregate raw formal candidate groups into conservative global root causes.

    Preserves 100% traceability back to ``member_candidate_ids``,
    ``member_capsules``, ``affected_rmws``, and ``triggering_operators``.
    """
    buckets: dict[str, dict[str, Any]] = {}
    ordered_keys: list[str] = []

    for raw in formal_candidates:
        if not isinstance(raw, Mapping):
            continue
        mod = str(raw.get("module_id") or "unknown").lower()
        rmw = str(raw.get("rmw") or "unknown")
        rule_id = str(raw.get("rule_id") or "unknown")
        failure_bucket = str(raw.get("failure_bucket") or "unknown")
        severity = str(raw.get("severity") or "medium").lower()
        cand_id = str(raw.get("candidate_id") or "")
        cap_path = _extract_capsule_path(raw)
        ops = list(raw.get("triggering_operators") or [])
        if not ops and raw.get("operator_chain"):
            ops = [str(raw["operator_chain"])]
        elif not ops and raw.get("operator_id"):
            ops = [str(raw["operator_id"])]

        scope_tag, canon_bucket = _canonical_root_cause_bucket(mod, rmw, rule_id, failure_bucket)
        rc_key = f"{mod}|{scope_tag}|{rule_id}|{canon_bucket}"

        if rc_key not in buckets:
            ordered_keys.append(rc_key)
            buckets[rc_key] = {
                "root_cause_key": rc_key,
                "module_id": mod,
                "scope_tag": scope_tag,
                "rule_id": rule_id,
                "canonical_bucket": canon_bucket,
                "severity": severity,
                "affected_rmws": [],
                "member_candidate_ids": [],
                "member_failure_buckets": [],
                "member_capsules": [],
                "triggering_operators": [],
                "variant_count": 0,
                "representative_capsule_path": cap_path,
                "representative_candidate_id": cand_id or None,
                "triage_status": "unverified",
            }

        grp = buckets[rc_key]
        grp["severity"] = _pick_higher_severity(grp["severity"], severity)
        if rmw not in grp["affected_rmws"]:
            grp["affected_rmws"].append(rmw)
        if cand_id and cand_id not in grp["member_candidate_ids"]:
            grp["member_candidate_ids"].append(cand_id)
        if failure_bucket not in grp["member_failure_buckets"]:
            grp["member_failure_buckets"].append(failure_bucket)
        if cap_path:
            if cap_path not in grp["member_capsules"]:
                grp["member_capsules"].append(cap_path)
            if not grp["representative_capsule_path"]:
                grp["representative_capsule_path"] = cap_path
                grp["representative_candidate_id"] = cand_id or grp["representative_candidate_id"]
        for op in ops:
            op_s = str(op)
            if op_s and op_s not in grp["triggering_operators"]:
                grp["triggering_operators"].append(op_s)
        grp["variant_count"] += max(1, int(raw.get("variant_count") or 1))

    root_causes: list[dict[str, Any]] = []
    by_module: dict[str, dict[str, int]] = {}
    cross_rmw_count = 0

    for idx, key in enumerate(ordered_keys, start=1):
        grp = buckets[key]
        grp["affected_rmws"].sort()
        rc_id = f"rc-{idx:03d}-{grp['module_id']}"
        entry = {
            "root_cause_id": rc_id,
            **grp,
            "member_group_count": len(grp["member_candidate_ids"]),
            "is_cross_rmw": len(grp["affected_rmws"]) >= 2,
        }
        if entry["is_cross_rmw"]:
            cross_rmw_count += 1
        root_causes.append(entry)

        mod = grp["module_id"]
        stat = by_module.setdefault(mod, {"raw_formal_groups": 0, "deduplicated_root_causes": 0})
        stat["raw_formal_groups"] += entry["member_group_count"]
        stat["deduplicated_root_causes"] += 1

    raw_count = len([r for r in formal_candidates if isinstance(r, Mapping)])
    dedup_count = len(root_causes)
    reduction_pct = (
        round(100.0 * (raw_count - dedup_count) / raw_count, 2) if raw_count > 0 else 0.0
    )

    return {
        "schema": GLOBAL_ROOT_CAUSE_SCHEMA,
        "campaign_id": campaign_id,
        "profile_id": profile_id,
        "raw_formal_group_count": raw_count,
        "deduplicated_root_cause_count": dedup_count,
        "cross_rmw_root_cause_count": cross_rmw_count,
        "deduplication_reduction_pct": reduction_pct,
        "by_module": by_module,
        "root_causes": root_causes,
    }
