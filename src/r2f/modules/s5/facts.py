"""Typed fact producer for S5_WIRE_CDR_PAYLOAD raw execution records (v1 & v2)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from r2f.core.pipeline import PreconditionCheck, PreconditionReport


def _tag_match(text: Any, prefix: str) -> bool:
    return isinstance(text, str) and (text.startswith(prefix) or text.startswith("/" + prefix))


def _is_tagged_event(event: Mapping[str, Any], msg_type: str, prefix: str, phase_hint: str) -> bool:
    if msg_type == "String":
        return _tag_match(event.get("value"), prefix)
    if msg_type == "Bool":
        if phase_hint == "seed":
            return event.get("phase") == "seed" and event.get("raw_int") == 0
        if phase_hint == "health":
            return event.get("phase") == "health_window" and event.get("raw_int") == 1
        return False
    if msg_type == "Float64":
        val = event.get("value")
        if not isinstance(val, (int, float)):
            return False
        if phase_hint == "seed":
            return abs(float(val) - 123.5) < 1e-6
        if phase_hint == "health":
            return 777.0 <= float(val) <= 785.0
        return False
    if msg_type == "UInt8MultiArray":
        prefix_hex = prefix.encode("ascii").hex()
        head = str(event.get("head_hex", ""))
        return bool(head) and head.startswith(prefix_hex[: len(head)])
    if msg_type == "NodeEntitiesInfo":
        return _tag_match(event.get("node_namespace"), prefix)
    if msg_type == "FieldType":
        return _tag_match(event.get("nested_type_name"), prefix)
    if msg_type == "SolidPrimitive":
        dims = event.get("dimensions") or []
        if not dims or not isinstance(dims[0], (int, float)):
            return False
        if phase_hint == "seed":
            return event.get("type") == 1 and abs(float(dims[0]) - 1.25) < 1e-6
        if phase_hint == "health":
            return event.get("type") == 2 and 777.0 <= float(dims[0]) <= 785.0
        return False
    if msg_type == "ParameterDescriptor":
        return _tag_match(event.get("name"), prefix)
    if msg_type == "ParameterEvent":
        return _tag_match(event.get("node"), prefix)
    if msg_type == "DiagnosticArray":
        return _tag_match(event.get("frame_id"), prefix)
    if msg_type == "KeyedWString":
        return _tag_match(event.get("key_tag"), prefix)
    return False


def _is_health_event(event: Mapping[str, Any], msg_type: str, nonce: str) -> bool:
    return _is_tagged_event(event, msg_type, f"HEALTH_{nonce}_", "health")


def _is_seed_event(event: Mapping[str, Any], msg_type: str, nonce: str) -> bool:
    return _is_tagged_event(event, msg_type, f"SEED_{nonce}_", "seed")


def _is_probe_event(event: Mapping[str, Any], msg_type: str, nonce: str) -> bool:
    return _is_tagged_event(event, msg_type, f"PROBE_{nonce}_", "probe")


def _has_uninit_or_corrupt_bytes(ev: Mapping[str, Any], operator_id: str) -> bool:
    """Detect non-printable / uninitialized memory artifacts or premature incomplete frag delivery."""
    if ev.get("bound_violated"):
        return True
    val = ev.get("value")
    if isinstance(val, str) and operator_id.startswith("b5.frag_"):
        # Our DATA_FRAG ASCII payloads use printable bytes; control bytes or incomplete len indicate dirty reassembly.
        if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in val):
            return True
        if "missing_tail" in operator_id and len(val) > 0:
            return True
    return False


class S5FactProducer:
    """FactProducer (`produce`) deriving auditable S5 facts from persisted raw.jsonl."""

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

        mode = str(record.get("mode", "single_shot"))
        operator_id = str(record.get("operator_id", ""))
        msg_type = str(record.get("msg_type", "String"))
        nonce = str(record.get("nonce", ""))
        rx_events = list(record.get("rx_events", []))
        sub_exit = dict(record.get("subscriber_exit", {}))
        rc = sub_exit.get("returncode")
        sig = sub_exit.get("signal_name")
        timed_out = bool(sub_exit.get("timed_out", False))

        seed_events: list[dict[str, Any]] = []
        health_events: list[dict[str, Any]] = []
        probe_events: list[dict[str, Any]] = []
        injected_deliveries: list[dict[str, Any]] = []

        for ev in rx_events:
            if _is_seed_event(ev, msg_type, nonce):
                seed_events.append(ev)
            elif _is_health_event(ev, msg_type, nonce):
                health_events.append(ev)
            elif mode == "cross_rmw_roundtrip" and _is_probe_event(ev, msg_type, nonce):
                probe_events.append(ev)
            else:
                injected_deliveries.append(ev)

        signal_crash = (not timed_out) and bool(
            sig is not None or (isinstance(rc, int) and (rc < 0 or rc >= 128))
        )
        template_captured = bool(record.get("template_captured", False))
        injected_packets = list(record.get("injected_packets", []))

        if mode == "cross_rmw_roundtrip":
            injection_performed = (record.get("inject_error") is None) and (record.get("harness_error") is None)
        else:
            injection_performed = (
                template_captured and len(injected_packets) > 0 and record.get("inject_error") is None
            )

        preconditions = PreconditionReport(
            checks=(
                PreconditionCheck(
                    name="baseline_seed_received",
                    passed=len(seed_events) >= 1,
                    detail="" if len(seed_events) >= 1 else "seed_not_received",
                ),
                PreconditionCheck(
                    name="mutation_or_probe_dispatched",
                    passed=injection_performed,
                    detail="" if injection_performed else (
                        str(record.get("harness_error") or record.get("sniff_error") or record.get("inject_error") or "template_not_captured")
                    ),
                ),
            )
        )

        bound_violations = [ev for ev in injected_deliveries if ev.get("bound_violated")]
        corrupt_deliveries = [
            ev for ev in injected_deliveries if _has_uninit_or_corrupt_bytes(ev, operator_id)
        ]

        # Cross-RMW positive round-trip check
        roundtrip_mismatch_reason = None
        if mode == "cross_rmw_roundtrip" and preconditions.passed:
            if len(probe_events) == 0:
                roundtrip_mismatch_reason = (
                    f"Positive cross-RMW {msg_type} probe from {record.get('pub_rmw')} "
                    f"was not received by {record.get('sub_rmw')}."
                )
            else:
                p0 = probe_events[0]
                if record.get("pub_variant") == "max_bound":
                    if msg_type == "NodeEntitiesInfo" and (
                        p0.get("node_namespace_len") != 256 or p0.get("node_name_len") != 256
                    ):
                        roundtrip_mismatch_reason = (
                            f"NodeEntitiesInfo max_bound length distorted across RMWs: "
                            f"ns={p0.get('node_namespace_len')}, name={p0.get('node_name_len')}"
                        )
                    elif msg_type == "FieldType" and p0.get("nested_type_name_len") != 255:
                        roundtrip_mismatch_reason = (
                            f"FieldType max_bound length distorted across RMWs: "
                            f"nested_type_name_len={p0.get('nested_type_name_len')}"
                        )

        proc_metrics = dict(record.get("proc_metrics") or {})
        rss_delta_kb = proc_metrics.get("rss_delta_kb")
        fd_delta = proc_metrics.get("fd_delta")
        submsg_kinds = sorted({str(p.get("submessage_kind", "DATA")) for p in injected_packets})

        return {
            "schema": "r2f.s5-wire-facts/v2",
            "mode": mode,
            "target_id": record.get("target_id"),
            "operator_id": operator_id,
            "operator_chain": record.get("operator_chain", operator_id),
            "family": record.get("family"),
            "capabilities": list(record.get("capabilities") or []),
            "rmw": record.get("rmw"),
            "pub_rmw": record.get("pub_rmw", record.get("rmw")),
            "sub_rmw": record.get("sub_rmw", record.get("rmw")),
            "domain_id": record.get("domain_id"),
            "msg_type": msg_type,
            "reliability": record.get("reliability"),
            "expect_invalid": bool(record.get("expect_invalid", True)),
            "preconditions": preconditions.to_dict(),
            "preconditions_passed": bool(preconditions.passed),
            "template_captured": template_captured,
            "injection_performed": injection_performed,
            "injected_packet_count": len(injected_packets),
            "injected_submessage_kinds": submsg_kinds,
            "injected_packet_hashes": [p.get("raw_sha256") for p in injected_packets[:16]],
            "sniff_error": record.get("sniff_error"),
            "inject_error": record.get("inject_error"),
            "harness_error": record.get("harness_error"),
            "seed_received_count": len(seed_events),
            "probe_received_count": len(probe_events),
            "health_received_count": len(health_events),
            "health_probe_passed": len(health_events) > 0,
            "injected_delivery_count": len(injected_deliveries),
            "injected_deliveries": injected_deliveries,
            "bound_violation_count": len(bound_violations),
            "bound_violations": bound_violations,
            "corrupt_delivery_count": len(corrupt_deliveries),
            "corrupt_deliveries": corrupt_deliveries,
            "roundtrip_mismatch_reason": roundtrip_mismatch_reason,
            "proc_metrics": proc_metrics,
            "rss_delta_kb": rss_delta_kb,
            "fd_delta": fd_delta,
            "malloc_perturb": record.get("malloc_perturb"),
            "subscriber_returncode": rc,
            "subscriber_signal": sig,
            "subscriber_signal_crash": signal_crash,
            "subscriber_timed_out": timed_out,
            "elapsed_sec": record.get("elapsed_sec"),
            "raw_path": raw_path,
            "raw_sha256": raw_sha256,
        }
