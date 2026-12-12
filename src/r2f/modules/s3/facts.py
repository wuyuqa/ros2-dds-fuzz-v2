"""Typed fact producer for S3_RTPS_DELIVERY_TEMPORAL raw execution records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from r2f.core.pipeline import PreconditionCheck, PreconditionReport


_DDS_STDERR_ERROR_TOKENS = (
    "nn_reorder_nackmap",
    "incorrect max sequence",
    "assertion",
    "segmentation fault",
    "double free",
    "corrupt",
    "malformed",
    "fatal",
    "abort",
    "bad_alloc",
    "terminate called",
)


def _has_dds_stderr_error(stderr_tail: str) -> bool:
    if not stderr_tail:
        return False
    low = stderr_tail.lower()
    return any(tok in low for tok in _DDS_STDERR_ERROR_TOKENS)


def _is_crash(exit_info: Mapping[str, Any]) -> bool:
    if exit_info.get("timed_out"):
        return False
    sig = exit_info.get("signal_name")
    rc = exit_info.get("returncode")
    return bool(sig is not None or (isinstance(rc, int) and (rc < 0 or rc >= 128)))


class S3FactProducer:
    """FactProducer (`produce`) deriving dual-endpoint S3 delivery & temporal facts."""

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
        target_dir = str(record.get("target_direction", "reader"))
        rx_events = list(record.get("rx_events", []))
        sub_qos = list(record.get("sub_qos_events", []))
        pub_qos = list(record.get("pub_qos_events", []))
        sub_exit = dict(record.get("subscriber_exit", {}))
        pub_exit = dict(record.get("publisher_exit", {}))
        sub_pm = dict(record.get("sub_proc_metrics", {}))
        pub_pm = dict(record.get("pub_proc_metrics", {}))
        traffic = dict(record.get("wire_traffic", {}))

        seed_events = [e for e in rx_events if str(e.get("value", "")).startswith(f"SEED_{nonce}_")]
        health_events = [e for e in rx_events if str(e.get("value", "")).startswith(f"HEALTH_{nonce}_")]
        burst_events = [e for e in rx_events if str(e.get("value", "")).startswith(f"BURST_{nonce}_")]
        other_events = [
            e for e in rx_events
            if not (
                str(e.get("value", "")).startswith(f"SEED_{nonce}_")
                or str(e.get("value", "")).startswith(f"HEALTH_{nonce}_")
                or str(e.get("value", "")).startswith(f"BURST_{nonce}_")
            )
        ]

        data_tpl_ok = bool(record.get("data_template_captured", False))
        ack_tpl_ok = bool(record.get("ack_template_captured", False))
        injected_packets = list(record.get("injected_packets", []))

        if target_dir == "qos_temporal":
            action_ok = (record.get("harness_error") is None) and (record.get("inject_error") is None)
            # For late joiner tests, missing seeds IS the bug we want to detect (not a precondition failure),
            # as long as publisher actually sent its seeds!
            seed_sent = int((record.get("seed_info") or {}).get("seed_count", 0))
            baseline_ok = seed_sent >= 1
            baseline_detail = "" if baseline_ok else "pub_seed_not_sent"
        else:
            action_ok = data_tpl_ok and len(injected_packets) > 0 and record.get("inject_error") is None
            baseline_ok = len(seed_events) >= 1
            baseline_detail = "" if baseline_ok else "seed_not_received"

        preconditions = PreconditionReport(
            checks=(
                PreconditionCheck("baseline_established", baseline_ok, baseline_detail),
                PreconditionCheck(
                    "action_or_injection_performed",
                    action_ok,
                    "" if action_ok else str(record.get("harness_error") or record.get("sniff_error") or record.get("inject_error") or "template_not_captured"),
                ),
            )
        )

        # Amplification ratio: SUT RTPS packets generated in response to injected packets
        inj_count = max(1, len(injected_packets))
        sut_resp_pkts = int(traffic.get("sut_response_packets", 0))
        amp_ratio = round(sut_resp_pkts / inj_count, 2) if target_dir != "qos_temporal" else 0.0

        # QoS callback counts
        deadline_cbs = sum(
            1 for e in (sub_qos + pub_qos)
            if e.get("kind") in ("requested_deadline_missed", "offered_deadline_missed")
        )
        liveliness_cbs = sum(
            1 for e in (sub_qos + pub_qos)
            if e.get("kind") in ("liveliness_changed", "liveliness_lost")
        )
        msg_lost_cbs = sum(1 for e in sub_qos if e.get("kind") == "message_lost")
        liveliness_not_alive_cbs = sum(
            1
            for e in (sub_qos + pub_qos)
            if e.get("kind") == "liveliness_changed" and int(e.get("not_alive_count") or 0) > 0
        )
        sub_stderr_tail = str(sub_exit.get("stderr_tail") or "")
        pub_stderr_tail = str(pub_exit.get("stderr_tail") or "")
        sub_dds_error = _has_dds_stderr_error(sub_stderr_tail)
        pub_dds_error = _has_dds_stderr_error(pub_stderr_tail)
        inj_submsg_kinds = sorted(
            {
                str(p.get("submessage_kind") or p.get("kind") or p.get("label") or "").upper()
                for p in injected_packets
                if isinstance(p, Mapping) and (p.get("submessage_kind") or p.get("kind") or p.get("label"))
            }
        )

        # Duplicate seed IDs check
        seed_ids = [str(e.get("value", "")).split("_")[:4] for e in seed_events]
        unique_seed_vals = {str(e.get("value", "")) for e in seed_events}

        return {
            "schema": "r2f.s3-delivery-facts/v1",
            "target_id": record.get("target_id"),
            "operator_id": record.get("operator_id"),
            "operator_chain": record.get("operator_chain", record.get("operator_id")),
            "family": record.get("family"),
            "capabilities": list(record.get("capabilities") or []),
            "rmw": record.get("rmw"),
            "domain_id": record.get("domain_id"),
            "target_direction": target_dir,
            "qos": dict(record.get("qos") or {}),
            "preconditions": preconditions.to_dict(),
            "preconditions_passed": preconditions.passed,
            "injection_performed": action_ok,
            "data_template_captured": data_tpl_ok,
            "ack_template_captured": ack_tpl_ok,
            "injected_packet_count": len(injected_packets),
            "injected_submessage_kinds": inj_submsg_kinds,
            "injected_packet_hashes": [p.get("raw_sha256") for p in injected_packets[:16]],
            "wire_traffic": traffic,
            "sut_response_packets": sut_resp_pkts,
            "amplification_ratio": amp_ratio,
            "seed_received_count": len(seed_events),
            "unique_seed_count": len(unique_seed_vals),
            "duplicate_seed_count": max(0, len(seed_ids) - len(unique_seed_vals)),
            "expect_min_seeds": int(record.get("expect_min_seeds", 1)),
            "expect_callback": record.get("expect_callback"),
            "health_received_count": len(health_events),
            "health_probe_passed": len(health_events) > 0,
            "burst_received_count": len(burst_events),
            "other_rx_count": len(other_events),
            "other_rx_samples": other_events[:4],
            "deadline_callback_count": deadline_cbs,
            "liveliness_callback_count": liveliness_cbs,
            "liveliness_not_alive_callback_count": liveliness_not_alive_cbs,
            "message_lost_callback_count": msg_lost_cbs,
            "sub_stderr_tail": sub_stderr_tail[-400:],
            "pub_stderr_tail": pub_stderr_tail[-400:],
            "sub_dds_error_detected": sub_dds_error,
            "pub_dds_error_detected": pub_dds_error,
            "sub_signal_crash": _is_crash(sub_exit),
            "pub_signal_crash": _is_crash(pub_exit),
            "sub_signal": sub_exit.get("signal_name"),
            "pub_signal": pub_exit.get("signal_name"),
            "sub_returncode": sub_exit.get("returncode"),
            "pub_returncode": pub_exit.get("returncode"),
            "sub_timed_out": bool(sub_exit.get("timed_out", False)),
            "pub_timed_out": bool(pub_exit.get("timed_out", False)),
            "sub_rss_delta_kb": sub_pm.get("rss_delta_kb"),
            "pub_rss_delta_kb": pub_pm.get("rss_delta_kb"),
            "sub_fd_delta": sub_pm.get("fd_delta"),
            "pub_fd_delta": pub_pm.get("fd_delta"),
            "sub_cpu_delta_ticks": sub_pm.get("cpu_delta_ticks"),
            "pub_cpu_delta_ticks": pub_pm.get("cpu_delta_ticks"),
            "elapsed_sec": record.get("elapsed_sec"),
            "raw_path": raw_path,
            "raw_sha256": raw_sha256,
        }
