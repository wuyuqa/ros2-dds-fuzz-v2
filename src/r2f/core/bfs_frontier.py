"""Unified Stratified Frontier BFS Scheduler (Depth-1 -> Depth-2 -> Depth-3) & Domain Buckets.

Implements a lightweight, deterministic, zero-duplicate breadth-first frontier
scheduler shared across all 7 modules (Issue 12):
  - Depth-1: Handled by each module's full-taxonomy atomic BFS plan.
  - Depth-2: Family-balanced BFS over distinct 2-operator pairs across dual RMWs,
    prioritizing pairs containing Depth-1 frontier seeds (anomalies or novel
    side-channel observations) at the front of the level queue.
  - Depth-3: Automatically promotes high-value Depth-2 frontier pairs into
    distinct 3-operator chains (family-balanced, zero-duplicate) once Depth-2
    completes (or on long time-budgeted runs).
  - Serializable checkpoint state (`to_checkpoint` / `from_checkpoint`) for
    seamless multi-cycle `--resume-from`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence


BFS_STATE_SCHEMA = "r2f.frontier-bfs-state/v1"


def allocate_domain_in_bucket(
    base_domain: int,
    index: int,
    *,
    pool_size: int | None = None,
) -> int:
    """Deterministically allocate a ROS_DOMAIN_ID inside a disjoint closed bucket.

    When ``pool_size`` is None or >= 100, preserves legacy ``((base + idx) % 100) + 100``
    behavior. When ``pool_size`` is set to a smaller bucket (e.g. ``18`` for 7-module
    concurrent workers), strictly confines all IDs to ``[lo, lo + span - 1]`` inside
    ``[100, 229]`` so concurrent module workers never overlap domains.
    """
    if pool_size is None or int(pool_size) >= 100:
        return ((int(base_domain) + int(index)) % 100) + 100
    span = max(1, min(int(pool_size), 130))
    lo = max(100, min(230 - span, int(base_domain)))
    return lo + (int(index) % span)


@dataclass(frozen=True)
class FrontierCandidate:
    """One scheduled Depth-2 or Depth-3 BFS combination."""

    depth: int
    ops: tuple[str, ...]
    rmw: str
    family: str
    chain_key: str
    generation: int = 0


def _round_robin_by_group(items: Sequence[tuple[str, Any]]) -> list[Any]:
    """Interleave ``(group_key, item)`` entries fairly round-robin across groups."""
    buckets: dict[str, list[Any]] = {}
    group_order: list[str] = []
    for g, item in items:
        if g not in buckets:
            buckets[g] = []
            group_order.append(g)
        buckets[g].append(item)

    result: list[Any] = []
    cursors = {g: 0 for g in group_order}
    remaining = len(items)
    while remaining > 0:
        progressed = False
        for g in group_order:
            c = cursors[g]
            b = buckets[g]
            if c < len(b):
                result.append(b[c])
                cursors[g] = c + 1
                remaining -= 1
                progressed = True
        if not progressed:
            break
    return result


class FrontierBFSScheduler:
    """Deterministic, family-balanced, zero-duplicate Depth-2/3 Frontier BFS scheduler."""

    def __init__(
        self,
        nodes: Sequence[tuple[str, str]],
        rmws: Sequence[str],
        *,
        max_depth: int = 3,
        max_d2_queue: int = 1200,
        max_d3_queue: int = 1200,
    ) -> None:
        # Preserve unique (op_id, family) order
        seen_ops: set[str] = set()
        ordered: list[tuple[str, str]] = []
        for op_id, fam in nodes:
            op_s = str(op_id)
            if op_s and op_s not in seen_ops:
                seen_ops.add(op_s)
                ordered.append((op_s, str(fam or "unknown")))
        self._nodes: list[tuple[str, str]] = ordered
        self._family_of: dict[str, str] = dict(ordered)
        self._rmws: list[str] = [str(r) for r in rmws if r] or ["rmw_fastrtps_cpp"]
        self._max_depth: int = max(2, int(max_depth))
        self._max_d2_queue: int = max(16, int(max_d2_queue))
        self._max_d3_queue: int = max(16, int(max_d3_queue))

        self._priority_d1: list[str] = []
        self._priority_d2: list[tuple[str, str]] = []
        self._seen_chains: set[str] = set()
        self._current_depth: int = 2
        self._generation: int = 0

        self._d2_built: bool = False
        self._d2_queue: list[tuple[tuple[str, str], str]] = []
        self._d2_cursor: int = 0

        self._d3_built: bool = False
        self._d3_queue: list[tuple[tuple[str, str, str], str]] = []
        self._d3_cursor: int = 0

    @property
    def current_depth(self) -> int:
        return self._current_depth

    @property
    def seen_count(self) -> int:
        return len(self._seen_chains)

    @property
    def priority_d1(self) -> tuple[str, ...]:
        return tuple(self._priority_d1)

    @property
    def priority_d2(self) -> tuple[tuple[str, str], ...]:
        return tuple(self._priority_d2)

    def register_observation(
        self,
        *,
        depth: int,
        ops: Sequence[str],
        is_anomaly: bool = False,
        side_channel_novel: bool = False,
    ) -> None:
        """Record an executed case outcome to prioritize frontier nodes in the next BFS level."""
        if not (is_anomaly or side_channel_novel):
            return
        op_tuple = tuple(str(o) for o in ops if o)
        if not op_tuple:
            return
        if depth <= 1:
            op0 = op_tuple[0]
            if op0 in self._family_of and op0 not in self._priority_d1:
                self._priority_d1.append(op0)
        elif depth == 2 and len(op_tuple) >= 2:
            pair = (op_tuple[0], op_tuple[1])
            if pair[0] in self._family_of and pair[1] in self._family_of and pair not in self._priority_d2:
                self._priority_d2.append(pair)

    def _build_d2_queue(self) -> None:
        if self._d2_built:
            return
        self._d2_built = True
        ops = [op for op, _ in self._nodes]
        if len(ops) < 2:
            self._d2_queue = []
            return

        prio_set = set(self._priority_d1)
        prio_grouped: list[tuple[str, tuple[str, str]]] = []
        rest_grouped: list[tuple[str, tuple[str, str]]] = []

        # Enumerate ordered/distinct pairs; keep cross-family and same-family balanced
        n = len(ops)
        for i in range(n):
            for j in range(i + 1, n):
                a, b = ops[i], ops[j]
                fam_a = self._family_of[a]
                fam_b = self._family_of[b]
                grp = f"{fam_a}|{fam_b}"
                if a in prio_set or b in prio_set:
                    # Put priority seed first when present so step-order favors active trigger
                    pair = (a, b) if a in prio_set else (b, a)
                    prio_grouped.append((grp, pair))
                else:
                    rest_grouped.append((grp, (a, b)))

        ordered_pairs = _round_robin_by_group(prio_grouped) + _round_robin_by_group(rest_grouped)
        queue: list[tuple[tuple[str, str], str]] = []
        for pair in ordered_pairs:
            for rmw in self._rmws:
                queue.append((pair, rmw))
                if len(queue) >= self._max_d2_queue:
                    break
            if len(queue) >= self._max_d2_queue:
                break
        self._d2_queue = queue

    def _build_d3_queue(self) -> None:
        if self._d3_built:
            return
        self._d3_built = True
        ops = [op for op, _ in self._nodes]
        if len(ops) < 3 or self._max_depth < 3:
            self._d3_queue = []
            return

        # Base Depth-2 seeds: prioritize D2 anomaly/novel frontier, then top D2 pairs
        base_pairs: list[tuple[str, str]] = list(self._priority_d2)
        if not base_pairs:
            self._build_d2_queue()
            seen_bp: set[tuple[str, str]] = set()
            for pair, _ in self._d2_queue:
                if pair not in seen_bp:
                    seen_bp.add(pair)
                    base_pairs.append(pair)
                if len(base_pairs) >= 24:
                    break

        grouped: list[tuple[str, tuple[str, str, str]]] = []
        prio_ops = [o for o in self._priority_d1 if o in self._family_of]
        other_ops = [o for o in ops if o not in set(prio_ops)]
        third_candidates = prio_ops + other_ops

        seen_triples: set[tuple[str, str, str]] = set()
        for a, b in base_pairs[:32]:
            for c in third_candidates:
                if c == a or c == b:
                    continue
                canon = tuple(sorted((a, b, c)))
                if canon in seen_triples:
                    continue
                seen_triples.add(canon)
                grouped.append((self._family_of[c], (a, b, c)))
                if len(grouped) >= self._max_d3_queue:
                    break
            if len(grouped) >= self._max_d3_queue:
                break

        ordered_triples = _round_robin_by_group(grouped)
        queue: list[tuple[tuple[str, str, str], str]] = []
        for triple in ordered_triples:
            for rmw in self._rmws:
                queue.append((triple, rmw))
                if len(queue) >= self._max_d3_queue:
                    break
            if len(queue) >= self._max_d3_queue:
                break
        self._d3_queue = queue

    def next_candidate(
        self,
        *,
        rmw_filter: str | None = None,
        allow_wrap: bool = True,
    ) -> FrontierCandidate | None:
        """Pop the next unseen Depth-2 or Depth-3 BFS candidate (optionally filtered by RMW)."""
        if len(self._nodes) < 2:
            return None

        for _attempt in range(2):
            if self._current_depth == 2:
                self._build_d2_queue()
                while self._d2_cursor < len(self._d2_queue):
                    pair, rmw = self._d2_queue[self._d2_cursor]
                    self._d2_cursor += 1
                    if rmw_filter is not None and rmw != rmw_filter:
                        continue
                    ck = f"g{self._generation}|d2|{rmw}|{pair[0]}+{pair[1]}"
                    if ck in self._seen_chains:
                        continue
                    self._seen_chains.add(ck)
                    return FrontierCandidate(
                        depth=2,
                        ops=pair,
                        rmw=rmw,
                        family=self._family_of.get(pair[0], "unknown"),
                        chain_key=ck,
                        generation=self._generation,
                    )
                if self._max_depth >= 3 and len(self._nodes) >= 3:
                    self._current_depth = 3
                    self._d3_built = False
                    self._d3_cursor = 0
                elif allow_wrap:
                    self._generation += 1
                    self._d2_cursor = 0
                    continue
                else:
                    return None

            if self._current_depth == 3:
                self._build_d3_queue()
                while self._d3_cursor < len(self._d3_queue):
                    triple, rmw = self._d3_queue[self._d3_cursor]
                    self._d3_cursor += 1
                    if rmw_filter is not None and rmw != rmw_filter:
                        continue
                    ck = f"g{self._generation}|d3|{rmw}|{triple[0]}+{triple[1]}+{triple[2]}"
                    if ck in self._seen_chains:
                        continue
                    self._seen_chains.add(ck)
                    return FrontierCandidate(
                        depth=3,
                        ops=triple,
                        rmw=rmw,
                        family=self._family_of.get(triple[0], "unknown"),
                        chain_key=ck,
                        generation=self._generation,
                    )
                if allow_wrap:
                    self._generation += 1
                    self._current_depth = 2
                    self._d2_built = False
                    self._d2_cursor = 0
                    self._d3_built = False
                    self._d3_cursor = 0
                    continue
                return None
        return None

    def to_checkpoint(self) -> dict[str, Any]:
        return {
            "schema": BFS_STATE_SCHEMA,
            "current_depth": self._current_depth,
            "generation": self._generation,
            "d2_cursor": self._d2_cursor,
            "d3_cursor": self._d3_cursor,
            "priority_d1": list(self._priority_d1),
            "priority_d2": [list(p) for p in self._priority_d2],
            "seen_chains": sorted(self._seen_chains),
        }

    def load_checkpoint(self, state: Mapping[str, Any] | None) -> None:
        if not isinstance(state, Mapping) or state.get("schema") != BFS_STATE_SCHEMA:
            return
        self._current_depth = max(2, min(self._max_depth, int(state.get("current_depth", 2))))
        self._generation = max(0, int(state.get("generation", 0)))
        self._priority_d1 = [str(x) for x in (state.get("priority_d1") or []) if str(x) in self._family_of]
        self._priority_d2 = [
            (str(p[0]), str(p[1]))
            for p in (state.get("priority_d2") or [])
            if isinstance(p, (list, tuple))
            and len(p) >= 2
            and str(p[0]) in self._family_of
            and str(p[1]) in self._family_of
        ]
        self._seen_chains = {str(x) for x in (state.get("seen_chains") or [])}
        self._d2_built = False
        self._d3_built = False
        self._d2_cursor = max(0, int(state.get("d2_cursor", 0)))
        self._d3_cursor = max(0, int(state.get("d3_cursor", 0)))
