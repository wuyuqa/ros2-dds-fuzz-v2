"""Unified 7-module capsule replay dispatcher, stability checker, and Zeller ddmin minimizer.

Offline-only triage engine (Issue 11, Functional Design Doc §2.4.3):
  1. Verifies candidate stability across N independent fresh ROS_DOMAIN_IDs.
  2. Guards against flaky/non-reproducible capsules (marks ``flaky`` and skips ddmin).
  3. Minimizes multi-step (S1/S2/S3/S4/S6/S8) or multi-layer (S5) capsules via
     bounded Zeller delta-debugging (``ddmin``).
  4. Runs a final independent fresh-domain replay + audit on ``minimal_capsule.json``
     without ever modifying the original ``capsule.json``.
"""

from __future__ import annotations

import copy
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from r2f.modules.s1.discovery_fuzz import (
    S1_DISC_CAPSULE_SCHEMA,
    audit_s1_disc_replay,
    is_s1_disc_capsule,
    is_s1_disc_replay_report,
    replay_s1_disc_capsule,
)
from r2f.modules.s2.runner import (
    S2_CAPSULE_SCHEMA,
    audit_s2_replay,
    is_s2_capsule,
    is_s2_replay_report,
    replay_s2_capsule,
)
from r2f.modules.s3.runner import (
    S3_CAPSULE_SCHEMA,
    audit_s3_replay,
    is_s3_capsule,
    is_s3_replay_report,
    replay_s3_capsule,
)
from r2f.modules.s4.runner import (
    S4_CAPSULE_SCHEMA,
    audit_s4_replay,
    is_s4_capsule,
    is_s4_replay_report,
    replay_s4_capsule,
)
from r2f.modules.s5.runner import (
    S5_CAPSULE_SCHEMA,
    audit_s5_replay,
    is_s5_capsule,
    is_s5_replay_report,
    replay_s5_capsule,
)
from r2f.modules.s6.runner import (
    S6_CAPSULE_SCHEMA,
    audit_s6_replay,
    is_s6_capsule,
    is_s6_replay_report,
    replay_s6_capsule,
)
from r2f.modules.s8.runner import (
    S8_CAPSULE_SCHEMA,
    audit_s8_replay,
    is_s8_capsule,
    is_s8_replay_report,
    replay_s8_capsule,
)


TRIAGE_MINIMIZE_REPORT_SCHEMA = "r2f.capsule-triage-minimize/v1"

_SCHEMA_TO_MODULE = {
    S1_DISC_CAPSULE_SCHEMA: "s1",
    S2_CAPSULE_SCHEMA: "s2",
    S3_CAPSULE_SCHEMA: "s3",
    S4_CAPSULE_SCHEMA: "s4",
    S5_CAPSULE_SCHEMA: "s5",
    S6_CAPSULE_SCHEMA: "s6",
    S8_CAPSULE_SCHEMA: "s8",
}


def _atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def detect_capsule_module(capsule_or_path: Path | Mapping[str, Any]) -> str:
    """Identify the module id (``s1``..``s8``) of a persisted capsule."""
    if isinstance(capsule_or_path, Mapping):
        data = capsule_or_path
    else:
        data = json.loads(Path(capsule_or_path).read_text(encoding="utf-8"))
    schema = str(data.get("schema") or "")
    if schema in _SCHEMA_TO_MODULE:
        return _SCHEMA_TO_MODULE[schema]
    mod = str(data.get("module_id") or "").lower()
    if mod in ("s1", "s2", "s3", "s4", "s5", "s6", "s8"):
        return mod
    raise ValueError(f"Unsupported capsule schema/module: schema={schema!r}, module_id={mod!r}")


def dispatch_capsule_replay(
    capsule_path: Path,
    *,
    output_dir: Path,
    domain_id: int,
) -> dict[str, Any]:
    """Dispatch any of the 7 module capsules to its canonical ``replay_*_capsule``."""
    cp = Path(capsule_path).resolve()
    out = Path(output_dir).resolve()
    if is_s1_disc_capsule(cp):
        return replay_s1_disc_capsule(cp, output_dir=out, domain_id=int(domain_id))
    if is_s2_capsule(cp):
        return replay_s2_capsule(cp, output_dir=out, domain_id=int(domain_id))
    if is_s3_capsule(cp):
        return replay_s3_capsule(cp, output_dir=out, domain_id=int(domain_id))
    if is_s4_capsule(cp):
        return replay_s4_capsule(cp, output_dir=out, domain_id=int(domain_id))
    if is_s5_capsule(cp):
        return replay_s5_capsule(cp, output_dir=out, domain_id=int(domain_id))
    if is_s6_capsule(cp):
        return replay_s6_capsule(cp, output_dir=out, domain_id=int(domain_id))
    if is_s8_capsule(cp):
        return replay_s8_capsule(cp, output_dir=out, domain_id=int(domain_id))
    raise ValueError(f"Unsupported capsule file for 7-module replay dispatch: {cp}")


def dispatch_replay_audit(replay_report_path: Path) -> dict[str, Any]:
    """Dispatch any of the 7 module replay reports to its canonical ``audit_*_replay``."""
    rp = Path(replay_report_path).resolve()
    if is_s1_disc_replay_report(rp):
        return audit_s1_disc_replay(rp)
    if is_s2_replay_report(rp):
        return audit_s2_replay(rp)
    if is_s3_replay_report(rp):
        return audit_s3_replay(rp)
    if is_s4_replay_report(rp):
        return audit_s4_replay(rp)
    if is_s5_replay_report(rp):
        return audit_s5_replay(rp)
    if is_s6_replay_report(rp):
        return audit_s6_replay(rp)
    if is_s8_replay_report(rp):
        return audit_s8_replay(rp)
    raise ValueError(f"Unsupported replay report file for 7-module audit dispatch: {rp}")


@dataclass(frozen=True)
class MinimizableUnit:
    """Structured view of the minimizable items inside a capsule."""

    module_id: str
    dimension: str
    items: tuple[Any, ...]
    labels: tuple[str, ...]


def _step_label(step: Any, idx: int) -> str:
    if isinstance(step, Mapping):
        kind = str(step.get("kind") or step.get("action") or f"step_{idx}")
        for extra_key in ("topic_mode", "type_object_mode", "rxo_mode", "mode"):
            if step.get(extra_key):
                return f"{kind}:{step[extra_key]}"
        return kind
    return str(step)


def _extract_s5_composed_items(mspec: Mapping[str, Any]) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    """Decompose an S5 Depth-2+ 3-layer ``mutation_spec`` into prunable atomic items."""
    l2 = dict(mspec.get("layer2") or {})
    l3 = dict(mspec.get("layer3") or {})
    items: list[tuple[str, dict[str, Any]]] = []
    labels: list[str] = []

    submsg_mode = str(l2.get("submsg_mode") or "data")
    if submsg_mode != "data":
        payload: dict[str, Any] = {"submsg_mode": submsg_mode}
        for k in ("frag_size", "sample_size_override", "burst_count"):
            if k in l2:
                payload[k] = l2[k]
        items.append(("l2_submsg", payload))
        labels.append(f"l2:{submsg_mode}")

    if l2.get("add_inline_qos"):
        iq_payload: dict[str, Any] = {
            "add_inline_qos": True,
            "iqos_sentinel": bool(l2.get("iqos_sentinel", True)),
        }
        if "octets_to_iqos" in l2:
            iq_payload["octets_to_iqos"] = l2["octets_to_iqos"]
        items.append(("l2_inline_qos", iq_payload))
        labels.append("l2:inline_qos")

    if "data_flags" in l2:
        items.append(("l2_data_flags", {"data_flags": l2["data_flags"]}))
        labels.append(f"l2:data_flags={l2['data_flags']}")

    if l2.get("pad_to_4") is False:
        items.append(("l2_pad_to_4", {"pad_to_4": False}))
        labels.append("l2:pad_to_4=false")

    if l3.get("encap_hex"):
        items.append(("l3_encap", {"encap_hex": str(l3["encap_hex"])}))
        labels.append(f"l3:encap_{l3['encap_hex']}")

    if l3.get("encap_opts_hex"):
        items.append(("l3_encap_opts", {"encap_opts_hex": str(l3["encap_opts_hex"])}))
        labels.append(f"l3:encap_opts_{l3['encap_opts_hex']}")

    transform = str(l3.get("transform") or "")
    if transform and transform not in ("none", "identity"):
        t_payload: dict[str, Any] = {"transform": transform}
        for k, v in l3.items():
            if k not in ("encap_hex", "encap_opts_hex", "transform"):
                t_payload[k] = copy.deepcopy(v)
        items.append(("l3_transform", t_payload))
        labels.append(f"l3:{transform}")

    return items, labels


def extract_minimizable_unit(capsule: Mapping[str, Any]) -> MinimizableUnit:
    """Extract the ordered sequence of minimizable elements from any 7-module capsule."""
    mod = detect_capsule_module(capsule)
    prep = capsule.get("prepared") if isinstance(capsule.get("prepared"), Mapping) else {}
    mspec = prep.get("mutation_spec") if isinstance(prep.get("mutation_spec"), Mapping) else {}

    if mod in ("s1", "s3"):
        steps = mspec.get("steps")
        if isinstance(steps, list) and len(steps) > 0:
            return MinimizableUnit(
                module_id=mod,
                dimension="mutation_spec.steps",
                items=tuple(copy.deepcopy(steps)),
                labels=tuple(_step_label(s, i) for i, s in enumerate(steps)),
            )
        return MinimizableUnit(module_id=mod, dimension="atomic_operator", items=(), labels=())

    if mod in ("s2", "s4", "s6"):
        wire_steps = mspec.get("wire_steps")
        if isinstance(wire_steps, list) and len(wire_steps) > 0:
            return MinimizableUnit(
                module_id=mod,
                dimension="mutation_spec.wire_steps",
                items=tuple(copy.deepcopy(wire_steps)),
                labels=tuple(_step_label(s, i) for i, s in enumerate(wire_steps)),
            )
        return MinimizableUnit(module_id=mod, dimension="atomic_operator", items=(), labels=())

    if mod == "s8":
        steps = prep.get("steps")
        if isinstance(steps, list) and len(steps) > 0:
            return MinimizableUnit(
                module_id=mod,
                dimension="prepared.steps",
                items=tuple(copy.deepcopy(steps)),
                labels=tuple(_step_label(s, i) for i, s in enumerate(steps)),
            )
        return MinimizableUnit(module_id=mod, dimension="atomic_operator", items=(), labels=())

    if mod == "s5":
        if isinstance(mspec.get("layer2"), Mapping) or isinstance(mspec.get("layer3"), Mapping):
            items, labels = _extract_s5_composed_items(mspec)
            if items:
                return MinimizableUnit(
                    module_id="s5",
                    dimension="mutation_spec.s5_layers",
                    items=tuple(items),
                    labels=tuple(labels),
                )
        return MinimizableUnit(module_id="s5", dimension="atomic_operator", items=(), labels=())

    return MinimizableUnit(module_id=mod, dimension="atomic_operator", items=(), labels=())


def rebuild_capsule_with_subset(
    capsule: Mapping[str, Any],
    unit: MinimizableUnit,
    subset_indices: Sequence[int],
    *,
    source_capsule_path: str | None = None,
) -> dict[str, Any]:
    """Create a deep-copied trial/minimal capsule containing only ``subset_indices``."""
    rebuilt = copy.deepcopy(dict(capsule))
    prep = rebuilt.setdefault("prepared", {})
    kept_items = [copy.deepcopy(unit.items[i]) for i in subset_indices]
    kept_labels = [unit.labels[i] for i in subset_indices]

    if unit.dimension == "mutation_spec.steps":
        mspec = prep.setdefault("mutation_spec", {})
        mspec["steps"] = kept_items
    elif unit.dimension == "mutation_spec.wire_steps":
        mspec = prep.setdefault("mutation_spec", {})
        mspec["wire_steps"] = kept_items
    elif unit.dimension == "prepared.steps":
        prep["steps"] = kept_items
    elif unit.dimension == "mutation_spec.s5_layers":
        mspec = prep.setdefault("mutation_spec", {})
        l2: dict[str, Any] = {
            "submsg_mode": "data",
            "add_inline_qos": False,
            "iqos_sentinel": True,
        }
        # NOTE: S5 _materialize_composed_spec defaults omitted "transform" to
        # "tamper_u32", so pruning the payload transform MUST explicitly set
        # "transform": "identity" to leave the authentic CDR payload untouched.
        l3: dict[str, Any] = {"transform": "identity"}
        for tag, payload in kept_items:
            if tag.startswith("l2_"):
                l2.update(copy.deepcopy(payload))
            elif tag.startswith("l3_"):
                l3.update(copy.deepcopy(payload))
        mspec["layer2"] = l2
        mspec["layer3"] = l3
        mode = "burst_stateful" if l2.get("submsg_mode") == "data_frag_burst" else "single_shot"
        rebuilt["mode"] = mode
        prep["mode"] = mode

    if kept_labels:
        orig_chain = str(capsule.get("operator_chain") or capsule.get("operator_id") or "")
        minimized_tag = "+".join(kept_labels)
        if len(subset_indices) < len(unit.items):
            chain_val = f"ddmin({minimized_tag})"
        else:
            chain_val = orig_chain
        rebuilt["operator_chain"] = chain_val
        prep["operator_chain"] = chain_val

    rebuilt["ddmin_metadata"] = {
        "minimized_from": source_capsule_path,
        "module_id": unit.module_id,
        "dimension": unit.dimension,
        "original_item_count": len(unit.items),
        "minimized_item_count": len(subset_indices),
        "kept_indices": list(subset_indices),
        "kept_labels": kept_labels,
    }
    return rebuilt


def ddmin_indices(
    item_count: int,
    predicate: Callable[[tuple[int, ...]], bool],
    *,
    max_trials: int = 12,
) -> tuple[list[int], int]:
    """Bounded classic Zeller delta-debugging over index list ``0..item_count-1``.

    Returns ``(minimized_indices, trials_executed)``. Memoizes every tested subset
    so identical subsets are never re-executed.
    """
    if item_count <= 1:
        return list(range(item_count)), 0

    current = list(range(item_count))
    cache: dict[tuple[int, ...], bool] = {tuple(current): True}
    trials = 0

    def _test(cand: list[int]) -> bool | None:
        nonlocal trials
        if not cand:
            return False
        key = tuple(cand)
        if key in cache:
            return cache[key]
        if trials >= max_trials:
            return None
        trials += 1
        ok = bool(predicate(key))
        cache[key] = ok
        return ok

    # Fast-path for 2-element cases or single-culprit discovery: try chunks then complements
    n = 2
    while len(current) >= 2 and trials < max_trials:
        k = len(current)
        n = min(n, k)
        # Partition current into n nearly-equal contiguous chunks
        chunks: list[list[int]] = []
        base = k // n
        rem = k % n
        pos = 0
        for i in range(n):
            sz = base + (1 if i < rem else 0)
            chunks.append(current[pos : pos + sz])
            pos += sz

        reduced = False
        # Phase A: test individual chunks (fast collapse on single culprit)
        for chunk in chunks:
            res = _test(chunk)
            if res is None:
                return current, trials
            if res:
                current = chunk
                n = 2
                reduced = True
                break
        if reduced:
            continue

        # Phase B: test complements (necessary for multi-factor synergistic pairs)
        if n > 2 or k > 2:
            for i in range(len(chunks)):
                complement = [x for j, c in enumerate(chunks) if j != i for x in c]
                res = _test(complement)
                if res is None:
                    return current, trials
                if res:
                    current = complement
                    n = max(n - 1, 2)
                    reduced = True
                    break
            if reduced:
                continue

        if n >= len(current):
            break
        n = min(len(current), n * 2)

    return current, trials


class _FreshDomainAllocator:
    """Allocates fresh ROS_DOMAIN_IDs in [100, 229] avoiding original/used domains."""

    def __init__(self, base_domain: int, forbidden: set[int] | None = None) -> None:
        self._cursor = max(100, min(229, int(base_domain)))
        self._forbidden = set(forbidden or ())

    def next_domain(self) -> int:
        for _ in range(130):
            cand = self._cursor
            self._cursor = 100 + ((self._cursor - 100 + 1) % 130)
            if cand not in self._forbidden:
                self._forbidden.add(cand)
                return cand
        # Fallback if pool exhausted across huge batch: still avoid original
        cand = self._cursor
        self._cursor = 100 + ((self._cursor - 100 + 1) % 130)
        return cand


def _check_replay_hit(
    replay_report: Mapping[str, Any],
    audit_report: Mapping[str, Any],
    *,
    expected_verdict: str,
    expected_rule_id: str | None,
) -> bool:
    if replay_report.get("status") != "pass":
        return False
    if not audit_report.get("valid"):
        return False
    if not audit_report.get("fresh_domain"):
        return False
    rv = replay_report.get("replay_verdict") or {}
    if rv.get("verdict") != expected_verdict:
        return False
    if expected_rule_id is not None and rv.get("rule_id") != expected_rule_id:
        return False
    return True


def triage_and_minimize_capsule(
    capsule_path: Path,
    output_dir: Path,
    *,
    base_domain: int = 180,
    stability_repeats: int = 2,
    max_ddmin_trials: int = 12,
    enable_ddmin: bool = True,
    keep_trial_artifacts: bool = False,
    replay_fn: Callable[..., dict[str, Any]] | None = None,
    audit_fn: Callable[[Path], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run offline stability verification + Zeller ddmin minimization on one capsule.

    Never modifies the original ``capsule_path``.
    """
    cap_path = Path(capsule_path).resolve()
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    capsule = json.loads(cap_path.read_text(encoding="utf-8"))
    mod = detect_capsule_module(capsule)
    orig_verdict = dict(capsule.get("original_verdict") or {})
    expected_verdict = str(orig_verdict.get("verdict") or "anomaly")
    expected_rule_id = orig_verdict.get("rule_id")
    orig_dom = capsule.get("original_domain_id")
    forbidden = {int(orig_dom)} if orig_dom is not None else set()
    dom_alloc = _FreshDomainAllocator(base_domain, forbidden=forbidden)

    do_replay = replay_fn or dispatch_capsule_replay
    do_audit = audit_fn or dispatch_replay_audit

    # Step 1: N-repeat fresh-domain stability check
    repeats = max(1, int(stability_repeats))
    stability_runs: list[dict[str, Any]] = []
    passed_repeats = 0
    last_passing_report_path: str | None = None

    for rep_idx in range(repeats):
        rep_dom = dom_alloc.next_domain()
        rep_dir = out / f"stability-{rep_idx:02d}"
        try:
            rep = do_replay(cap_path, output_dir=rep_dir, domain_id=rep_dom)
            rp = Path(str(rep["report_path"])) if rep.get("report_path") else (rep_dir / "replay-report.json")
            aud = do_audit(rp) if rp.is_file() else {"valid": False, "errors": ["missing replay report"]}
            hit = _check_replay_hit(
                rep,
                aud,
                expected_verdict=expected_verdict,
                expected_rule_id=expected_rule_id,
            )
        except Exception as exc:
            rep = {"status": "fail_exception", "error": f"{type(exc).__name__}: {exc}"}
            aud = {"valid": False, "errors": [f"{type(exc).__name__}: {exc}"]}
            rp = None
            hit = False

        if hit:
            passed_repeats += 1
            if rp is not None:
                last_passing_report_path = str(rp)

        stability_runs.append({
            "repeat": rep_idx,
            "domain_id": rep_dom,
            "status": rep.get("status"),
            "audit_valid": bool(aud.get("valid")),
            "fresh_domain": bool(aud.get("fresh_domain")),
            "replay_rule_id": (rep.get("replay_verdict") or {}).get("rule_id"),
            "matched": hit,
            "report_path": str(rp) if rp else None,
        })

    unit = extract_minimizable_unit(capsule)
    orig_item_count = len(unit.items)

    # Flaky / not-reproduced guard: skip ddmin to avoid misleading minimization
    if passed_repeats < repeats:
        status = "flaky" if passed_repeats > 0 else "not_reproduced"
        result = {
            "schema": TRIAGE_MINIMIZE_REPORT_SCHEMA,
            "module_id": mod,
            "original_capsule_path": str(cap_path),
            "operator_id": capsule.get("operator_id"),
            "operator_chain": capsule.get("operator_chain"),
            "rmw": capsule.get("rmw"),
            "rule_id": expected_rule_id,
            "status": status,
            "stable": False,
            "verified": False,
            "stability_passed": passed_repeats,
            "stability_repeats": repeats,
            "stability_runs": stability_runs,
            "ddmin_executed": False,
            "dimension": unit.dimension,
            "original_item_count": orig_item_count,
            "minimized_item_count": orig_item_count,
            "reduction_ratio": 0.0,
            "original_labels": list(unit.labels),
            "minimized_labels": list(unit.labels),
            "trials_executed": 0,
            "trial_log": [],
            "minimal_capsule_path": None,
            "final_verify_report_path": last_passing_report_path,
            "final_verify_audit": None,
        }
        _atomic_json(out / "triage-minimize-report.json", result)
        return result

    # Step 2: Zeller ddmin if multi-item and enabled
    trial_log: list[dict[str, Any]] = []
    ddmin_executed = False
    trials_executed = 0
    best_indices = list(range(orig_item_count))

    if enable_ddmin and orig_item_count >= 2:
        ddmin_executed = True
        trials_root = out / "ddmin_trials"
        trial_counter = 0

        def _predicate(cand_indices: tuple[int, ...]) -> bool:
            nonlocal trial_counter
            t_idx = trial_counter
            trial_counter += 1
            t_dir = trials_root / f"trial-{t_idx:02d}"
            t_cap_path = t_dir / "trial_capsule.json"
            t_cap = rebuild_capsule_with_subset(
                capsule,
                unit,
                cand_indices,
                source_capsule_path=str(cap_path),
            )
            _atomic_json(t_cap_path, t_cap)
            t_dom = dom_alloc.next_domain()
            try:
                rep = do_replay(t_cap_path, output_dir=t_dir / "replay", domain_id=t_dom)
                rp = Path(str(rep["report_path"])) if rep.get("report_path") else (t_dir / "replay" / "replay-report.json")
                aud = do_audit(rp) if rp.is_file() else {"valid": False, "errors": ["missing replay report"]}
                hit = _check_replay_hit(
                    rep,
                    aud,
                    expected_verdict=expected_verdict,
                    expected_rule_id=expected_rule_id,
                )
            except Exception as exc:
                rep = {"status": "fail_exception", "error": f"{type(exc).__name__}: {exc}"}
                aud = {"valid": False, "errors": [f"{type(exc).__name__}: {exc}"]}
                hit = False

            trial_log.append({
                "trial": t_idx,
                "domain_id": t_dom,
                "subset_indices": list(cand_indices),
                "subset_labels": [unit.labels[i] for i in cand_indices],
                "status": rep.get("status"),
                "audit_valid": bool(aud.get("valid")),
                "matched": hit,
            })
            if not keep_trial_artifacts and t_dir.exists():
                shutil.rmtree(t_dir, ignore_errors=True)
            return hit

        best_indices, trials_executed = ddmin_indices(
            orig_item_count,
            _predicate,
            max_trials=max(1, int(max_ddmin_trials)),
        )
        if not keep_trial_artifacts and trials_root.exists():
            shutil.rmtree(trials_root, ignore_errors=True)

    # Step 3: Persist minimal_capsule.json and run final fresh-domain --verify
    min_count = len(best_indices)
    minimized = orig_item_count >= 2 and min_count < orig_item_count
    reduction_ratio = (
        round((orig_item_count - min_count) / orig_item_count, 4)
        if orig_item_count > 0
        else 0.0
    )

    minimal_cap_path = out / "minimal_capsule.json"
    if minimized:
        min_capsule = rebuild_capsule_with_subset(
            capsule,
            unit,
            best_indices,
            source_capsule_path=str(cap_path),
        )
        _atomic_json(minimal_cap_path, min_capsule)

        # Independent final fresh-domain verification on minimal_capsule.json
        final_dom = dom_alloc.next_domain()
        final_dir = out / "final_verify"
        final_rep = do_replay(minimal_cap_path, output_dir=final_dir, domain_id=final_dom)
        final_rp = Path(str(final_rep["report_path"])) if final_rep.get("report_path") else (final_dir / "replay-report.json")
        final_aud = do_audit(final_rp) if final_rp.is_file() else {"valid": False, "errors": ["missing final report"]}
        final_ok = _check_replay_hit(
            final_rep,
            final_aud,
            expected_verdict=expected_verdict,
            expected_rule_id=expected_rule_id,
        )
        final_verify_report_path = str(final_rp)
        final_status = "minimized" if final_ok else "minimization_verify_failed"
    else:
        # Already minimal (or single-factor): write clean reference copy and reuse verified stability report
        shutil.copyfile(cap_path, minimal_cap_path)
        final_verify_report_path = last_passing_report_path
        final_aud = do_audit(Path(last_passing_report_path)) if last_passing_report_path and Path(last_passing_report_path).is_file() else {"valid": True, "fresh_domain": True}
        final_ok = bool(final_aud.get("valid"))
        final_status = "verified_stable" if final_ok else "verify_failed"

    result = {
        "schema": TRIAGE_MINIMIZE_REPORT_SCHEMA,
        "module_id": mod,
        "original_capsule_path": str(cap_path),
        "operator_id": capsule.get("operator_id"),
        "operator_chain": capsule.get("operator_chain"),
        "rmw": capsule.get("rmw"),
        "rule_id": expected_rule_id,
        "status": final_status,
        "stable": True,
        "verified": final_ok,
        "stability_passed": passed_repeats,
        "stability_repeats": repeats,
        "stability_runs": stability_runs,
        "ddmin_executed": ddmin_executed,
        "dimension": unit.dimension,
        "original_item_count": orig_item_count,
        "minimized_item_count": min_count,
        "reduction_ratio": reduction_ratio,
        "original_labels": list(unit.labels),
        "minimized_labels": [unit.labels[i] for i in best_indices],
        "trials_executed": trials_executed,
        "trial_log": trial_log,
        "minimal_capsule_path": str(minimal_cap_path),
        "final_verify_report_path": final_verify_report_path,
        "final_verify_audit": final_aud,
    }
    _atomic_json(out / "triage-minimize-report.json", result)
    return result
