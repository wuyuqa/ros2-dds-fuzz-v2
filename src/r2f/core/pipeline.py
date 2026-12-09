"""Unified lightweight fuzz pipeline spine shared across r2f modules (S1 / S5).

Implements the core contracts from the functional design doc (Sections 2.1-2.4):
- PreconditionReport: strict readiness gating (missing baseline -> inconclusive)
- CandidateKey: coarse_key (1 root cause = 1 formal candidate) & fine_key (variant)
- ArtifactDiet: keep full hex/evidence on anomalies, slim clean passes
- UnifiedCandidateLedger: deduplicated root-cause ledger supporting verified/unverified/provisional
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class PreconditionCheck:
    name: str
    passed: bool
    detail: str = ""


@dataclass(frozen=True)
class PreconditionReport:
    """Explicit readiness/injection gate evaluated prior to any anomaly rule."""

    checks: tuple[PreconditionCheck, ...]

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def failure_reason(self) -> str | None:
        for c in self.checks:
            if not c.passed:
                return c.detail or c.name
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "failure_reason": self.failure_reason,
            "checks": [
                {"name": c.name, "passed": c.passed, "detail": c.detail}
                for c in self.checks
            ],
        }


@dataclass(frozen=True)
class CandidateKey:
    """Two-tier deduplication key: coarse_key groups same root cause; fine_key preserves variant."""

    module_id: str
    rmw: str
    rule_id: str
    failure_bucket: str
    operator_chain: str
    msg_type: str
    delivery_signature: str

    @property
    def coarse_key(self) -> str:
        return f"{self.module_id}|{self.rmw}|{self.rule_id}|{self.failure_bucket}"

    @property
    def fine_key(self) -> str:
        return (
            f"{self.coarse_key}|{self.operator_chain}|{self.msg_type}|{self.delivery_signature}"
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "coarse_key": self.coarse_key,
            "fine_key": self.fine_key,
            "module_id": self.module_id,
            "rmw": self.rmw,
            "rule_id": self.rule_id,
            "failure_bucket": self.failure_bucket,
            "operator_chain": self.operator_chain,
            "msg_type": self.msg_type,
            "delivery_signature": self.delivery_signature,
        }


def make_candidate_key(
    *,
    module_id: str,
    rmw: str,
    rule_id: str,
    failure_bucket: str,
    operator_chain: str,
    msg_type: str = "unknown",
    delivery_signature: str = "none",
) -> CandidateKey:
    return CandidateKey(
        module_id=str(module_id),
        rmw=str(rmw),
        rule_id=str(rule_id),
        failure_bucket=str(failure_bucket),
        operator_chain=str(operator_chain),
        msg_type=str(msg_type),
        delivery_signature=str(delivery_signature),
    )


class ArtifactDiet:
    """Slim clean-pass raw payloads while preserving full byte-level evidence on anomalies."""

    @staticmethod
    def apply(raw_record: Mapping[str, Any], *, keep_full: bool) -> dict[str, Any]:
        record = dict(raw_record)
        if keep_full:
            record["artifact_diet_applied"] = False
            return record

        # Strip bulky raw hex dumps from clean passes while retaining SHA-256 and lengths.
        tpl = record.get("template")
        if isinstance(tpl, Mapping):
            slim_tpl = {k: v for k, v in tpl.items() if k != "raw_hex"}
            record["template"] = slim_tpl

        pkts = record.get("injected_packets")
        if isinstance(pkts, list):
            slim_pkts = []
            for p in pkts:
                if isinstance(p, Mapping):
                    slim_pkts.append({k: v for k, v in p.items() if k != "raw_hex"})
                else:
                    slim_pkts.append(p)
            record["injected_packets"] = slim_pkts

        record["artifact_diet_applied"] = True
        return record


@dataclass
class _RootCauseGroup:
    coarse_key: str
    module_id: str
    rmw: str
    rule_id: str
    failure_bucket: str
    severity: str
    status: str  # "verified" | "unverified" | "provisional"
    is_differential: bool
    primary: dict[str, Any]
    fine_keys: list[str] = field(default_factory=list)
    operators: list[str] = field(default_factory=list)
    msg_types: list[str] = field(default_factory=list)
    variant_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "coarse_key": self.coarse_key,
            "module_id": self.module_id,
            "rmw": self.rmw,
            "rule_id": self.rule_id,
            "failure_bucket": self.failure_bucket,
            "severity": self.severity,
            "status": self.status,
            "is_differential": self.is_differential,
            "variant_count": self.variant_count,
            "operators": list(self.operators),
            "msg_types": list(self.msg_types),
            "fine_keys": list(self.fine_keys),
            "primary_candidate": self.primary,
        }


class UnifiedCandidateLedger:
    """Deduplicating candidate ledger enforcing '1 independent root cause = 1 formal candidate'."""

    def __init__(self, *, module_id: str, run_id: str, cycle_id: str, profile_id: str | None = None):
        self.module_id = module_id
        self.run_id = run_id
        self.cycle_id = cycle_id
        self.profile_id = profile_id
        self._groups: dict[str, _RootCauseGroup] = {}
        self._raw_events: list[dict[str, Any]] = []

    def record(
        self,
        candidate: Mapping[str, Any],
        key: CandidateKey,
        *,
        status: str = "unverified",
        is_differential: bool = False,
    ) -> bool:
        """Record an anomaly event. Returns True if it opened a brand-new coarse_key group."""
        entry = dict(candidate)
        entry["coarse_key"] = key.coarse_key
        entry["fine_key"] = key.fine_key
        entry["failure_bucket"] = key.failure_bucket
        entry["status"] = status
        entry["is_differential"] = is_differential
        self._raw_events.append(entry)

        existing = self._groups.get(key.coarse_key)
        if existing is None:
            group = _RootCauseGroup(
                coarse_key=key.coarse_key,
                module_id=key.module_id,
                rmw=key.rmw,
                rule_id=key.rule_id,
                failure_bucket=key.failure_bucket,
                severity=str(entry.get("severity", "medium")),
                status=status,
                is_differential=is_differential,
                primary=entry,
                fine_keys=[key.fine_key],
                operators=[key.operator_chain],
                msg_types=[key.msg_type],
                variant_count=1,
            )
            self._groups[key.coarse_key] = group
            return True

        existing.variant_count += 1
        if key.fine_key not in existing.fine_keys:
            existing.fine_keys.append(key.fine_key)
        if key.operator_chain not in existing.operators:
            existing.operators.append(key.operator_chain)
        if key.msg_type not in existing.msg_types:
            existing.msg_types.append(key.msg_type)
        # Promote status if verified
        if status == "verified":
            existing.status = "verified"
        elif status == "unverified" and existing.status == "provisional":
            existing.status = "unverified"
        return False

    @property
    def formal_root_cause_count(self) -> int:
        return sum(
            1
            for g in self._groups.values()
            if (not g.is_differential) and g.status != "provisional"
        )

    @property
    def differential_group_count(self) -> int:
        return sum(1 for g in self._groups.values() if g.is_differential)

    @property
    def provisional_count(self) -> int:
        return sum(1 for g in self._groups.values() if g.status == "provisional")

    def to_dict(self) -> dict[str, Any]:
        groups = [g.to_dict() for g in self._groups.values()]
        formal_candidates = [
            {**g.primary, "variant_count": g.variant_count, "triggering_operators": list(g.operators)}
            for g in self._groups.values()
            if (not g.is_differential) and g.status != "provisional"
        ]
        diff_candidates = [
            {**g.primary, "variant_count": g.variant_count, "triggering_operators": list(g.operators)}
            for g in self._groups.values()
            if g.is_differential
        ]
        provisional_candidates = [
            {**g.primary, "variant_count": g.variant_count, "triggering_operators": list(g.operators)}
            for g in self._groups.values()
            if g.status == "provisional"
        ]
        return {
            "schema": "r2f.candidate-ledger/v2",
            "module_id": self.module_id,
            "run_id": self.run_id,
            "cycle_id": self.cycle_id,
            "profile_id": self.profile_id,
            "formal_root_cause_count": self.formal_root_cause_count,
            "differential_group_count": self.differential_group_count,
            "provisional_count": self.provisional_count,
            "raw_anomaly_event_count": len(self._raw_events),
            # Backwards-compatible fields
            "candidate_count": len(formal_candidates) + len(diff_candidates),
            "candidates": formal_candidates + diff_candidates,
            "formal_candidates": formal_candidates,
            "differential_candidates": diff_candidates,
            "provisional_candidates": provisional_candidates,
            "root_cause_groups": groups,
        }
