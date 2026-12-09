"""Typed fact producer for S5_WIRE_CDR_PAYLOAD raw execution records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping


def _is_health_event(event: Mapping[str, Any], msg_type: str, nonce: str) -> bool:
    if msg_type == "String":
        val = event.get("value")
        return isinstance(val, str) and val.startswith(f"HEALTH_{nonce}_")
    if msg_type == "Bool":
        # Publisher sends False for SEED and True for HEALTH; accept phase == health_window and raw_int == 1
        return event.get("phase") == "health_window" and event.get("raw_int") == 1
    if msg_type == "Float64":
        val = event.get("value")
        return isinstance(val, (int, float)) and 777.0 <= float(val) <= 785.0
    if msg_type == "UInt8MultiArray":
        prefix_hex = f"HEALTH_{nonce}_".encode("ascii").hex()
        head = str(event.get("head_hex", ""))
        return head.startswith(prefix_hex[: len(head)])
    return False


def _is_seed_event(event: Mapping[str, Any], msg_type: str, nonce: str) -> bool:
    if msg_type == "String":
        val = event.get("value")
        return isinstance(val, str) and val.startswith(f"SEED_{nonce}_")
    if msg_type == "Bool":
        return event.get("phase") == "seed" and event.get("raw_int") == 0
    if msg_type == "Float64":
        val = event.get("value")
        return isinstance(val, (int, float)) and abs(float(val) - 123.5) < 1e-6
    if msg_type == "UInt8MultiArray":
        prefix_hex = f"SEED_{nonce}_".encode("ascii").hex()
        head = str(event.get("head_hex", ""))
        return head.startswith(prefix_hex[: len(head)])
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

        msg_type = str(record.get("msg_type", "String"))
        nonce = str(record.get("nonce", ""))
        rx_events = list(record.get("rx_events", []))
        sub_exit = dict(record.get("subscriber_exit", {}))
        rc = sub_exit.get("returncode")
        sig = sub_exit.get("signal_name")
        timed_out = bool(sub_exit.get("timed_out", False))

        seed_events = []
        health_events = []
        injected_deliveries = []
        for ev in rx_events:
            if _is_seed_event(ev, msg_type, nonce):
                seed_events.append(ev)
            elif _is_health_event(ev, msg_type, nonce):
                health_events.append(ev)
            else:
                injected_deliveries.append(ev)

        signal_crash = (not timed_out) and bool(
            sig is not None or (isinstance(rc, int) and (rc < 0 or rc >= 128))
        )
        template_captured = bool(record.get("template_captured", False))
        injected_packets = list(record.get("injected_packets", []))
        injection_performed = template_captured and len(injected_packets) > 0 and record.get("inject_error") is None

        return {
            "schema": "r2f.s5-wire-facts/v1",
            "target_id": record.get("target_id"),
            "operator_id": record.get("operator_id"),
            "family": record.get("family"),
            "rmw": record.get("rmw"),
            "domain_id": record.get("domain_id"),
            "msg_type": msg_type,
            "reliability": record.get("reliability"),
            "expect_invalid": bool(record.get("expect_invalid", True)),
            "template_captured": template_captured,
            "injection_performed": injection_performed,
            "injected_packet_count": len(injected_packets),
            "injected_packet_hashes": [p.get("raw_sha256") for p in injected_packets],
            "sniff_error": record.get("sniff_error"),
            "inject_error": record.get("inject_error"),
            "harness_error": record.get("harness_error"),
            "seed_received_count": len(seed_events),
            "health_received_count": len(health_events),
            "health_probe_passed": len(health_events) > 0,
            "injected_delivery_count": len(injected_deliveries),
            "injected_deliveries": injected_deliveries,
            "subscriber_returncode": rc,
            "subscriber_signal": sig,
            "subscriber_signal_crash": signal_crash,
            "subscriber_timed_out": timed_out,
            "elapsed_sec": record.get("elapsed_sec"),
            "raw_path": raw_path,
            "raw_sha256": raw_sha256,
        }
