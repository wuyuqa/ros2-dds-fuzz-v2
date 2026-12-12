"""Objective anomaly oracles (7 canonical rules) & root-cause CandidateKey for S3."""

from __future__ import annotations

from typing import Any, Mapping

from r2f.core.pipeline import CandidateKey, make_candidate_key

RULE_ENDPOINT_CRASH = "delivery.endpoint_signal_crash"
RULE_ENDPOINT_HANG = "delivery.endpoint_hang_or_deadlock"
RULE_RETRANSMIT_STORM = "delivery.retransmit_storm_amplification"
RULE_RESOURCE_SPIKE = "delivery.resource_exhaustion_spike"
RULE_VISIBILITY_VIOLATION = "delivery.late_joiner_or_visibility_violation"
RULE_TEMPORAL_CALLBACK = "delivery.temporal_qos_callback_violation"
RULE_CROSS_RMW_DIFF = "delivery.cross_rmw_differential"

RSS_SPIKE_THRESHOLD_KB = 65536  # >= 64 MiB
FD_SPIKE_THRESHOLD = 32
STORM_MIN_PACKETS = 120
STORM_MIN_AMP_RATIO = 50.0
CPU_SPIN_THRESHOLD_TICKS = 15


def _is_expected_unauth_rtps_window_advance(facts: Mapping[str, Any]) -> bool:
    """Return True when health drop is strictly expected unauthenticated RTPS window advance.

    Without DDS Security (SROS2), a forged HEARTBEAT/GAP carrying a higher ``firstSN`` or
    ``gapList.base`` legitimately advances a StatefulReader's minimum expected sequence number
    per OMG RTPS v2.3 §8.4.12, causing subsequent lower-SN health probes to be skipped cleanly.
    Real implementation defects (e.g. Fast DDS DATA_FRAG+GAP CPU spinlock / permanent hang, or
    Cyclone DDS inverted-HEARTBEAT UINT64_MAX wrap) exhibit at least one objective fault signal:
    process timeout, CPU spin, DDS error log on stderr, or spurious not-alive liveliness flap.
    """
    if facts.get("sub_timed_out") or facts.get("pub_timed_out"):
        return False
    if str(facts.get("target_direction", "reader")) not in ("reader", "both"):
        return False
    sub_cpu = facts.get("sub_cpu_delta_ticks")
    pub_cpu = facts.get("pub_cpu_delta_ticks")
    if (isinstance(sub_cpu, int) and sub_cpu >= CPU_SPIN_THRESHOLD_TICKS) or (
        isinstance(pub_cpu, int) and pub_cpu >= CPU_SPIN_THRESHOLD_TICKS
    ):
        return False
    if facts.get("sub_dds_error_detected") or facts.get("pub_dds_error_detected"):
        return False
    if int(facts.get("liveliness_not_alive_callback_count", 0)) > 0:
        return False
    kinds = {str(k).upper() for k in (facts.get("injected_submessage_kinds") or [])}
    return bool(kinds & {"HEARTBEAT", "GAP"})


def derive_s3_candidate_key(facts: Mapping[str, Any], verdict: Mapping[str, Any]) -> CandidateKey:
    rule_id = str(verdict.get("rule_id") or "unknown")
    rmw = str(facts.get("rmw") or "unknown")
    op_chain = str(facts.get("operator_chain") or facts.get("operator_id") or "unknown")
    tdir = str(facts.get("target_direction", "reader"))

    if rule_id == RULE_ENDPOINT_CRASH:
        who = "pub" if facts.get("pub_signal_crash") else "sub"
        sig = facts.get("pub_signal") if who == "pub" else facts.get("sub_signal")
        bucket = f"crash:{who}:{sig}:{tdir}"
        dsig = f"{who}_{sig}"
    elif rule_id == RULE_ENDPOINT_HANG:
        pub_to = bool(facts.get("pub_timed_out"))
        sub_to = bool(facts.get("sub_timed_out"))
        h_cnt = int(facts.get("health_received_count", 0))
        if pub_to:
            bucket = f"hang:pub_timeout:{tdir}"
        elif sub_to and h_cnt > 0:
            bucket = f"hang:sub_teardown_deadlock:{tdir}"
        elif sub_to:
            bucket = f"hang:sub_permanent_timeout:{tdir}"
        else:
            bucket = f"hang:health_drop:{tdir}:{facts.get('family')}"
        dsig = f"pub_to={pub_to}_sub_to={sub_to}_h={h_cnt}"
    elif rule_id == RULE_RETRANSMIT_STORM:
        bucket = f"storm:{tdir}:{facts.get('family')}"
        dsig = f"pkts={facts.get('sut_response_packets')}_amp={facts.get('amplification_ratio')}"
    elif rule_id == RULE_RESOURCE_SPIKE:
        who = "pub" if (facts.get("pub_rss_delta_kb") or 0) >= RSS_SPIKE_THRESHOLD_KB else "sub"
        bucket = f"resource:{who}_spike:{tdir}"
        dsig = f"sub_rss={facts.get('sub_rss_delta_kb')}_pub_rss={facts.get('pub_rss_delta_kb')}"
    elif rule_id == RULE_VISIBILITY_VIOLATION:
        bucket = f"visibility:{facts.get('family')}:{facts.get('operator_id')}"
        dsig = f"seeds={facts.get('unique_seed_count')}/{facts.get('expect_min_seeds')}"
    elif rule_id == RULE_TEMPORAL_CALLBACK:
        bucket = f"temporal_cb:{facts.get('expect_callback')}"
        dsig = f"dl={facts.get('deadline_callback_count')}_lv={facts.get('liveliness_callback_count')}"
    else:
        bucket = f"other:{facts.get('family')}"
        dsig = op_chain

    return make_candidate_key(
        module_id="s3",
        rmw=rmw,
        rule_id=rule_id,
        failure_bucket=bucket,
        operator_chain=op_chain,
        msg_type="String",
        delivery_signature=dsig,
    )


class S3Oracle:
    """Oracle (`evaluate`) checking all 6 per-case S3 rules with strict precondition gating."""

    def evaluate(self, scenario, facts: Mapping[str, Any]) -> dict[str, Any]:
        operator_id = facts.get("operator_id")
        family = facts.get("family")
        rmw = facts.get("rmw")
        target_id = facts.get("target_id") or getattr(scenario, "target_id", "delivery.rtps_control_sm.fuzz_v1")

        pre = facts.get("preconditions")
        pre_ok = bool(pre.get("passed")) if isinstance(pre, Mapping) else bool(facts.get("preconditions_passed"))
        if not pre_ok:
            return {
                "verdict": "inconclusive",
                "candidate_eligible": False,
                "rule_id": None,
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (pre.get("failure_reason") if isinstance(pre, Mapping) else None) or "precondition_failed",
            }

        # 1. Fatal signal crash on Pub or Sub
        if facts.get("sub_signal_crash") or facts.get("pub_signal_crash"):
            who = "publisher" if facts.get("pub_signal_crash") else "subscriber"
            sig = facts.get("pub_signal") if who == "publisher" else facts.get("sub_signal")
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_ENDPOINT_CRASH,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": f"{who} crashed with signal {sig} on {rmw} under {operator_id}.",
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v

        # 2. Hang / deadlock / CPU spinlock on Pub or Sub, or anomalous health probe failure
        sub_cpu = facts.get("sub_cpu_delta_ticks")
        pub_cpu = facts.get("pub_cpu_delta_ticks")
        cpu_spin = (isinstance(sub_cpu, int) and sub_cpu >= CPU_SPIN_THRESHOLD_TICKS) or (
            isinstance(pub_cpu, int) and pub_cpu >= CPU_SPIN_THRESHOLD_TICKS
        )
        health_dropped = not facts.get("health_probe_passed")
        if health_dropped and _is_expected_unauth_rtps_window_advance(facts):
            return {
                "verdict": "pass",
                "candidate_eligible": False,
                "rule_id": None,
                "expected_protocol_behavior": "unauthenticated_rtps_window_advance",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Health probe skipped by expected unauthenticated HEARTBEAT/GAP sequence-window "
                    f"advance on {rmw} under {operator_id} (clean exit, sub_cpu={sub_cpu}, no DDS error)."
                ),
            }
        if facts.get("sub_timed_out") or facts.get("pub_timed_out") or cpu_spin or health_dropped:
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_ENDPOINT_HANG,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Endpoint hang/health drop on {rmw} under {operator_id} "
                    f"(sub_to={facts.get('sub_timed_out')}, pub_to={facts.get('pub_timed_out')}, "
                    f"sub_cpu={sub_cpu}, health={facts.get('health_received_count')})."
                ),
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v

        # 3. Retransmit storm amplification (> 50x and >= 120 SUT RTPS packets in 0.55s)
        sut_pkts = int(facts.get("sut_response_packets", 0))
        amp = float(facts.get("amplification_ratio", 0.0))
        if sut_pkts >= STORM_MIN_PACKETS and amp >= STORM_MIN_AMP_RATIO:
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_RETRANSMIT_STORM,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"RTPS retransmit/control storm on {rmw} under {operator_id}: "
                    f"sut_response_packets={sut_pkts} (amplification={amp}x)."
                ),
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v

        # 4. Resource exhaustion spike on Pub or Sub
        sub_rss = facts.get("sub_rss_delta_kb")
        pub_rss = facts.get("pub_rss_delta_kb")
        sub_fd = facts.get("sub_fd_delta")
        pub_fd = facts.get("pub_fd_delta")
        if (
            (isinstance(sub_rss, int) and sub_rss >= RSS_SPIKE_THRESHOLD_KB)
            or (isinstance(pub_rss, int) and pub_rss >= RSS_SPIKE_THRESHOLD_KB)
            or (isinstance(sub_fd, int) and sub_fd >= FD_SPIKE_THRESHOLD)
            or (isinstance(pub_fd, int) and pub_fd >= FD_SPIKE_THRESHOLD)
        ):
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_RESOURCE_SPIKE,
                "severity": "high",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Resource spike on {rmw} under {operator_id}: "
                    f"sub_rss_delta_kb={sub_rss}, pub_rss_delta_kb={pub_rss}, sub_fd={sub_fd}, pub_fd={pub_fd}."
                ),
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v

        # 5. Late-joiner TRANSIENT_LOCAL visibility violation
        exp_seeds = int(facts.get("expect_min_seeds", 1))
        uniq_seeds = int(facts.get("unique_seed_count", 0))
        if exp_seeds > 1 and uniq_seeds < exp_seeds:
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_VISIBILITY_VIOLATION,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": (
                    f"Late-joiner visibility shortfall on {rmw} under {operator_id}: "
                    f"received {uniq_seeds}/{exp_seeds} unique historical TRANSIENT_LOCAL samples."
                ),
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v

        # 6. Temporal QoS event callback violation
        exp_cb = facts.get("expect_callback")
        if exp_cb == "deadline" and int(facts.get("deadline_callback_count", 0)) < 1:
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_TEMPORAL_CALLBACK,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": f"Expected deadline_missed QoS callback did not fire on {rmw} during silence window.",
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v
        if exp_cb == "liveliness" and int(facts.get("liveliness_callback_count", 0)) < 1:
            v = {
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_TEMPORAL_CALLBACK,
                "severity": "medium",
                "target_id": target_id,
                "operator_id": operator_id,
                "family": family,
                "rmw": rmw,
                "reason": f"Expected liveliness QoS callback did not fire on {rmw} after lease expiry.",
            }
            v["candidate_key"] = derive_s3_candidate_key(facts, v).to_dict()
            return v

        return {
            "verdict": "pass",
            "candidate_eligible": False,
            "rule_id": None,
            "target_id": target_id,
            "operator_id": operator_id,
            "family": family,
            "rmw": rmw,
            "reason": "RTPS delivery/temporal behavior and dual-endpoint health passed cleanly.",
        }


def evaluate_s3_cross_rmw_differential(results: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Compare same-operator S3 outcomes across Fast DDS vs Cyclone DDS."""
    by_op: dict[str, list[Mapping[str, Any]]] = {}
    for entry in results:
        op = entry.get("operator_chain") or entry.get("operator_id")
        if op:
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
            f = e["facts"]
            v = e["verdict"]
            sigs[rmw] = {
                "verdict": v.get("verdict"),
                "rule_id": v.get("rule_id"),
                "crashed": bool(f.get("sub_signal_crash") or f.get("pub_signal_crash")),
                "hung": bool(f.get("sub_timed_out") or f.get("pub_timed_out") or not f.get("health_probe_passed")),
                "storm": int(f.get("sut_response_packets", 0)) >= STORM_MIN_PACKETS,
                "capsule_path": e.get("capsule_path"),
            }
        tuples = {(s["verdict"], s["rule_id"]) for s in sigs.values()}
        if len(tuples) > 1:
            first = next(iter(by_rmw.values()))
            diffs.append({
                "verdict": "anomaly",
                "candidate_eligible": True,
                "rule_id": RULE_CROSS_RMW_DIFF,
                "severity": "medium",
                "target_id": first.get("target_id"),
                "operator_id": op_id,
                "family": first.get("family"),
                "rmws": sorted(by_rmw.keys()),
                "per_rmw": sigs,
                "reason": (
                    f"Cross-RMW S3 differential on {op_id}: "
                    + ", ".join(f"{r}({s['verdict']}/{s['rule_id']})" for r, s in sigs.items())
                ),
            })
    return diffs
