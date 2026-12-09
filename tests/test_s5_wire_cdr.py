"""Fast offline unit tests for S5_WIRE_CDR_PAYLOAD (marked s5; < 5s)."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from r2f.core.registry import Registry
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s5 import (
    RULE_CROSS_RMW_DIFF,
    RULE_MALFORMED_ACCEPTED,
    RULE_POST_MUTATION_DOS,
    RULE_SIGNAL_CRASH,
    S5FactProducer,
    S5Oracle,
    S5_OPERATORS,
    WIRE_CDR_BOUNDS_TARGET,
    WIRE_CDR_INTEROP_TARGET,
    audit_s5_replay,
    evaluate_cross_rmw_differential,
    is_s5_profile,
    materialize_wire_packets,
    register as register_s5,
    replay_s5_capsule,
    run_s5_cycle,
)
from r2f.runtime.rtps_wire_carrier import (
    ENCAP_CDR_LE,
    FLAG_DATA_PRESENT,
    FLAG_ENDIAN_LE,
    SUBMSG_DATA,
    SUBMSG_DATA_FRAG,
    build_rtps_data_frag_packets,
    build_rtps_data_packet,
    parse_rtps_data_packet,
)

pytestmark = pytest.mark.s5


def _synthetic_rtps_data_packet(seq_num: int = 1, text: bytes = b"SEED_TEST_0\x00") -> bytes:
    header = b"RTPS\x02\x03\x01\x0f" + b"\x11" * 12
    cdr = struct.pack("<I", len(text)) + text
    serialized = ENCAP_CDR_LE + b"\x00\x00" + cdr
    body = (
        struct.pack("<HH", 0, 16)
        + b"\x00\x00\x13\x04"  # readerEntityId
        + b"\x00\x00\x13\x03"  # user writerEntityId (0x03)
        + struct.pack("<iI", 0, seq_num)
        + serialized
    )
    while len(body) % 4:
        body += b"\x00"
    sm = struct.pack("<BBH", SUBMSG_DATA, FLAG_ENDIAN_LE | FLAG_DATA_PRESENT, len(body)) + body
    return header + sm


def test_rtps_parse_and_rebuild_roundtrip():
    raw = _synthetic_rtps_data_packet(seq_num=7, text=b"HELLO_S5\x00")
    tpl = parse_rtps_data_packet(raw, src_port=40000, dst_port=54161)
    assert tpl is not None
    assert tpl.writer_seq_num == 7
    assert tpl.writer_entity_id == b"\x00\x00\x13\x03"
    assert tpl.encapsulation_kind == ENCAP_CDR_LE
    assert b"HELLO_S5" in tpl.cdr_payload

    rebuilt = build_rtps_data_packet(tpl, seq_num=8, cdr_payload=struct.pack("<I", 4) + b"OK!\x00")
    tpl2 = parse_rtps_data_packet(rebuilt)
    assert tpl2 is not None
    assert tpl2.writer_seq_num == 8
    assert b"OK!" in tpl2.cdr_payload


def test_rtps_data_frag_builder_header_layout():
    tpl = parse_rtps_data_packet(_synthetic_rtps_data_packet(seq_num=3))
    assert tpl is not None
    pkts = build_rtps_data_frag_packets(
        tpl,
        seq_num=4,
        fragments=[b"A" * 16, b"B" * 16],
        sample_size=32,
        fragment_size=16,
    )
    assert len(pkts) == 2
    sm_id, flags, _ = struct.unpack("<BBH", pkts[0][20:24])
    assert sm_id == SUBMSG_DATA_FRAG
    assert flags == FLAG_ENDIAN_LE
    extra_fl, oct_iqos = struct.unpack("<HH", pkts[0][24:28])
    assert extra_fl == 0 and oct_iqos == 28
    frag_start, frags_in_sm, frag_size, sample_size = struct.unpack("<IHHI", pkts[0][44:56])
    assert (frag_start, frags_in_sm, frag_size, sample_size) == (1, 1, 16, 32)


def test_all_s5_families_and_operators_materialize():
    tpl = parse_rtps_data_packet(_synthetic_rtps_data_packet(seq_num=10))
    assert tpl is not None
    families = {op.family for op in S5_OPERATORS.values()}
    assert families == {"S5.B1", "S5.B2", "S5.B3", "S5.B4", "S5.B5"}
    for op_id in S5_OPERATORS:
        pkts = materialize_wire_packets(tpl, {"operator_id": op_id})
        assert len(pkts) >= 1
        assert pkts[0]["bytes"].startswith(b"RTPS")
        assert pkts[0]["seq_num"] == 11


def test_s5_registers_alongside_s1_in_shared_registry():
    registry = Registry()
    register_s1(registry)
    register_s5(registry)
    assert "s1" in registry.modules
    assert "s5" in registry.modules
    assert WIRE_CDR_BOUNDS_TARGET in registry.targets
    assert WIRE_CDR_INTEROP_TARGET in registry.targets
    services = registry.get_services(WIRE_CDR_BOUNDS_TARGET)
    assert callable(services.mutation_provider.prepare)
    assert callable(services.carrier.apply)
    assert callable(services.fact_producer.produce)
    assert callable(services.oracle.evaluate)
    lineage = registry.get_rule_lineage(WIRE_CDR_BOUNDS_TARGET, RULE_SIGNAL_CRASH)
    assert lineage["module_id"] == "s5"


def test_s5_oracle_detects_crash_dos_malformed_and_clean_pass():
    producer = S5FactProducer()
    oracle = S5Oracle()

    def _base_raw(**overrides):
        rec = {
            "target_id": WIRE_CDR_BOUNDS_TARGET,
            "operator_id": "b2.str_len_uint32_max",
            "family": "S5.B2",
            "rmw": "rmw_fastrtps_cpp",
            "domain_id": 180,
            "msg_type": "String",
            "nonce": "abc",
            "expect_invalid": True,
            "template_captured": True,
            "injected_packets": [{"index": 0, "raw_sha256": "deadbeef"}],
            "rx_events": [
                {"event": "rx", "phase": "seed", "value": "SEED_abc_0"},
                {"event": "rx", "phase": "health_window", "value": "HEALTH_abc_1"},
            ],
            "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
        }
        rec.update(overrides)
        return rec

    # 1. Clean rejection + health pass
    v_pass = oracle.evaluate(None, producer.produce(_base_raw()))
    assert v_pass["verdict"] == "pass"
    assert v_pass["candidate_eligible"] is False

    # 2. Signal crash (SIGSEGV -11)
    v_crash = oracle.evaluate(
        None,
        producer.produce(
            _base_raw(subscriber_exit={"returncode": -11, "signal_name": "SIGSEGV", "timed_out": False})
        ),
    )
    assert v_crash["verdict"] == "anomaly"
    assert v_crash["candidate_eligible"] is True
    assert v_crash["rule_id"] == RULE_SIGNAL_CRASH

    # 3. Post-mutation DoS (no health probes delivered, or harness timeout killed with SIGKILL)
    v_dos = oracle.evaluate(
        None,
        producer.produce(_base_raw(rx_events=[{"event": "rx", "phase": "seed", "value": "SEED_abc_0"}])),
    )
    assert v_dos["verdict"] == "anomaly"
    assert v_dos["rule_id"] == RULE_POST_MUTATION_DOS

    v_timeout_dos = oracle.evaluate(
        None,
        producer.produce(
            _base_raw(
                rx_events=[{"event": "rx", "phase": "seed", "value": "SEED_abc_0"}],
                subscriber_exit={"returncode": -9, "signal_name": "SIGKILL", "timed_out": True},
            )
        ),
    )
    assert v_timeout_dos["verdict"] == "anomaly"
    assert v_timeout_dos["rule_id"] == RULE_POST_MUTATION_DOS

    # 4. Malformed payload accepted and delivered to callback
    v_mal = oracle.evaluate(
        None,
        producer.produce(
            _base_raw(
                rx_events=[
                    {"event": "rx", "phase": "seed", "value": "SEED_abc_0"},
                    {"event": "rx", "phase": "post_inject", "value": "GARBAGE", "repr": "'GARBAGE'"},
                    {"event": "rx", "phase": "health_window", "value": "HEALTH_abc_1"},
                ]
            )
        ),
    )
    assert v_mal["verdict"] == "anomaly"
    assert v_mal["rule_id"] == RULE_MALFORMED_ACCEPTED

    # 5. Tool failure (template not captured) -> inconclusive, NOT candidate
    v_inc = oracle.evaluate(None, producer.produce(_base_raw(template_captured=False, injected_packets=[])))
    assert v_inc["verdict"] == "inconclusive"
    assert v_inc["candidate_eligible"] is False


def test_cross_rmw_differential_oracle():
    results = [
        {
            "target_id": WIRE_CDR_BOUNDS_TARGET,
            "operator_id": "b3.bool_non_canonical_255",
            "family": "S5.B3",
            "rmw": "rmw_fastrtps_cpp",
            "facts": {
                "injection_performed": True,
                "injected_delivery_count": 1,
                "injected_deliveries": [{"repr": "True"}],
                "subscriber_signal_crash": False,
                "health_probe_passed": True,
            },
            "verdict": {"verdict": "anomaly", "rule_id": RULE_MALFORMED_ACCEPTED},
        },
        {
            "target_id": WIRE_CDR_BOUNDS_TARGET,
            "operator_id": "b3.bool_non_canonical_255",
            "family": "S5.B3",
            "rmw": "rmw_cyclonedds_cpp",
            "facts": {
                "injection_performed": True,
                "injected_delivery_count": 0,
                "injected_deliveries": [],
                "subscriber_signal_crash": False,
                "health_probe_passed": True,
            },
            "verdict": {"verdict": "pass", "rule_id": None},
        },
    ]
    diffs = evaluate_cross_rmw_differential(results)
    assert len(diffs) == 1
    assert diffs[0]["rule_id"] == RULE_CROSS_RMW_DIFF
    assert diffs[0]["per_rmw"]["rmw_fastrtps_cpp"]["accepted"] is True
    assert diffs[0]["per_rmw"]["rmw_cyclonedds_cpp"]["accepted"] is False


def test_s5_profile_plan_and_mocked_cycle_plus_replay(tmp_path: Path):
    profile_path = Path(__file__).resolve().parents[1] / "config/s5_fuzz/profiles/s5-wire-cdr-explore.json"
    profile = json.loads(profile_path.read_text())
    assert is_s5_profile(profile)

    # Plan-only run must not execute carrier
    plan_report = run_s5_cycle(
        tmp_path / "plan",
        profile=profile,
        cycle_id="test-plan",
        run_id="run-plan",
        execute=False,
    )
    assert plan_report["budget"]["planned"] == len(profile["operators"]) * len(profile["rmws"])
    assert plan_report["budget"]["actual"] == 0

    # Mocked carrier cycle + fresh-domain replay & audit
    class _StubCarrier:
        def accepts(self, scenario):
            return scenario.target_id.startswith("wire.")

        def apply(self, scenario, prepared, *, execution):
            out = Path(execution["output_dir"])
            out.mkdir(parents=True, exist_ok=True)
            nonce = prepared["nonce"]
            raw = {
                "schema": "r2f.s5-wire-raw/v1",
                "target_id": scenario.target_id,
                "operator_id": prepared["operator_id"],
                "family": prepared["family"],
                "rmw": execution["rmw"],
                "domain_id": execution["domain_id"],
                "msg_type": prepared["msg_type"],
                "nonce": nonce,
                "expect_invalid": prepared["expect_invalid"],
                "template_captured": True,
                "injected_packets": [{"index": 0, "raw_sha256": "cafebabe"}],
                "rx_events": [
                    {"event": "rx", "phase": "seed", "value": f"SEED_{nonce}_0"},
                    {"event": "rx", "phase": "post_inject", "value": "BAD_STR", "repr": "'BAD_STR'"},
                    {"event": "rx", "phase": "health_window", "value": f"HEALTH_{nonce}_1"},
                ],
                "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            }
            raw_path = out / "raw.jsonl"
            raw_bytes = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
            raw_path.write_bytes(raw_bytes)
            import hashlib
            return {"raw_path": str(raw_path), "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(), "raw": raw}

    mini_profile = {
        **profile,
        "operators": ["b3.str_missing_nul_terminator"],
        "rmws": ["rmw_fastrtps_cpp"],
    }
    exec_report = run_s5_cycle(
        tmp_path / "exec",
        profile=mini_profile,
        cycle_id="test-exec",
        run_id="run-exec",
        execute=True,
        domain_id=140,
        carrier=_StubCarrier(),
    )
    assert exec_report["candidate_count"] == 1
    cap_path = Path(exec_report["results"][0]["capsule_path"])
    replay_res = replay_s5_capsule(cap_path, output_dir=tmp_path / "replay", domain_id=199, carrier=_StubCarrier())
    assert replay_res["status"] == "pass"
    assert replay_res["fresh_domain"] is True
    audit = audit_s5_replay(Path(replay_res["report_path"]))
    assert audit["valid"] is True
