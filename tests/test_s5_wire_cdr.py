"""Fast offline unit tests for S5_WIRE_CDR_PAYLOAD, shared pipeline, and taxonomy (marked s5; < 5s)."""

from __future__ import annotations

import hashlib
import json
import random
import struct
from pathlib import Path

import pytest

from r2f.core.pipeline import (
    ArtifactDiet,
    PreconditionCheck,
    PreconditionReport,
    UnifiedCandidateLedger,
)
from r2f.core.registry import Registry
from r2f.core.taxonomy import compute_taxonomy_coverage, infer_s1_capabilities
from r2f.modules.s1.cross_rmw_discovery import is_s1_cross_rmw_profile, run_s1_cross_rmw_cycle
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s5 import (
    RULE_CROSS_RMW_DIFF,
    RULE_CROSS_RMW_ROUNDTRIP,
    RULE_MALFORMED_ACCEPTED,
    RULE_POST_MUTATION_DOS,
    RULE_RESOURCE_SPIKE,
    RULE_SIGNAL_CRASH,
    RULE_UNINIT_OR_CORRUPT,
    S5FactProducer,
    S5Oracle,
    S5_OPERATORS,
    WIRE_CDR_BOUNDS_TARGET,
    WIRE_CDR_INTEROP_TARGET,
    audit_s5_replay,
    available_s5_operators,
    derive_s5_candidate_key,
    evaluate_cross_rmw_differential,
    generate_evolved_case,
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


def test_all_s5_families_operators_and_depth2_evolution_materialize():
    tpl = parse_rtps_data_packet(_synthetic_rtps_data_packet(seq_num=10))
    assert tpl is not None
    families = {op.family for op in S5_OPERATORS.values()}
    assert families == {"S5.B1", "S5.B2", "S5.B3", "S5.B4", "S5.B5"}
    for op_id in S5_OPERATORS:
        pkts = materialize_wire_packets(tpl, {"operator_id": op_id})
        assert len(pkts) >= 1
        assert pkts[0]["bytes"].startswith(b"RTPS")
        assert pkts[0]["seq_num"] >= 11

    # Depth-2+ 3-layer compositional evolution materializes cleanly across 20 deterministic seeds
    rng = random.Random(42)
    for i in range(20):
        evo = generate_evolved_case(rng, evolution_index=i, rmws=["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"])
        pkts = materialize_wire_packets(tpl, evo["mutation_spec"])
        assert len(pkts) >= 1
        assert pkts[0]["bytes"].startswith(b"RTPS")


def test_taxonomy_coverage_exceeds_85_pct_for_both_s5_and_s1():
    # S5 zero-compile built-in operators alone must exceed 85% (both capability and bug-weighted)
    builtin_ops = available_s5_operators(include_client_idl=False)
    builtin_caps = {cap for op_id in builtin_ops for cap in S5_OPERATORS[op_id].capabilities}
    s5_cov = compute_taxonomy_coverage("s5", builtin_caps, scope="builtin_zero_compile")
    assert s5_cov["meets_85_pct_goal"] is True
    assert s5_cov["capability_coverage_pct"] >= 85.0
    assert s5_cov["weighted_coverage_pct"] >= 85.0

    # With optional client-only IDL overlay, S5 reaches 100%
    all_caps = {cap for op in S5_OPERATORS.values() for cap in op.capabilities}
    s5_full = compute_taxonomy_coverage("s5", all_caps, scope="with_client_idl")
    assert s5_full["capability_coverage_pct"] == 100.0

    # S1 registered catalog exceeds 85%
    s1_cov = compute_taxonomy_coverage("s1", infer_s1_capabilities(include_registered_catalog=True), scope="catalog")
    assert s1_cov["meets_85_pct_goal"] is True
    assert s1_cov["capability_coverage_pct"] >= 85.0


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
    for rule_id in (RULE_SIGNAL_CRASH, RULE_UNINIT_OR_CORRUPT, RULE_RESOURCE_SPIKE, RULE_CROSS_RMW_ROUNDTRIP):
        lineage = registry.get_rule_lineage(WIRE_CDR_BOUNDS_TARGET, rule_id)
        assert lineage["module_id"] == "s5"


def test_s5_oracle_all_six_rules_and_root_cause_dedup():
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
            "injected_packets": [{"index": 0, "submessage_kind": "DATA", "raw_sha256": "deadbeef"}],
            "rx_events": [
                {"event": "rx", "phase": "seed", "value": "SEED_abc_0"},
                {"event": "rx", "phase": "health_window", "value": "HEALTH_abc_1"},
            ],
            "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            "proc_metrics": {"rss_delta_kb": 128, "fd_delta": 0},
        }
        rec.update(overrides)
        return rec

    # 1. Clean pass
    v_pass = oracle.evaluate(None, producer.produce(_base_raw()))
    assert v_pass["verdict"] == "pass"

    # 2. Signal crash
    v_crash = oracle.evaluate(
        None,
        producer.produce(_base_raw(subscriber_exit={"returncode": -11, "signal_name": "SIGSEGV", "timed_out": False})),
    )
    assert v_crash["rule_id"] == RULE_SIGNAL_CRASH

    # 3. Uninitialized / bounded-constraint violation
    v_bound = oracle.evaluate(
        None,
        producer.produce(
            _base_raw(
                operator_id="b2.bounded_str_node_info_over_256",
                msg_type="NodeEntitiesInfo",
                rx_events=[
                    {"event": "rx", "phase": "seed", "node_namespace": "/SEED_abc_0"},
                    {
                        "event": "rx",
                        "phase": "post_inject",
                        "node_namespace": "/" + "X" * 299,
                        "bound_violated": True,
                        "bound_detail": "ns_len=300>256",
                    },
                    {"event": "rx", "phase": "health_window", "node_namespace": "/HEALTH_abc_1"},
                ],
            )
        ),
    )
    assert v_bound["rule_id"] == RULE_UNINIT_OR_CORRUPT

    # 4. Post-mutation DoS (including timeout-killed subscriber)
    v_timeout_dos = oracle.evaluate(
        None,
        producer.produce(
            _base_raw(
                rx_events=[{"event": "rx", "phase": "seed", "value": "SEED_abc_0"}],
                subscriber_exit={"returncode": -9, "signal_name": "SIGKILL", "timed_out": True},
            )
        ),
    )
    assert v_timeout_dos["rule_id"] == RULE_POST_MUTATION_DOS

    # 5. Resource spike (>= 64 MiB RSS surge)
    v_rss = oracle.evaluate(
        None,
        producer.produce(_base_raw(proc_metrics={"rss_delta_kb": 80000, "fd_delta": 0})),
    )
    assert v_rss["rule_id"] == RULE_RESOURCE_SPIKE

    # 6. Cross-RMW positive round-trip mismatch
    v_rt = oracle.evaluate(
        None,
        producer.produce(
            _base_raw(
                mode="cross_rmw_roundtrip",
                operator_id="b1.cross_rmw_roundtrip_node_info",
                msg_type="NodeEntitiesInfo",
                pub_rmw="rmw_fastrtps_cpp",
                sub_rmw="rmw_cyclonedds_cpp",
                pub_variant="max_bound",
                expect_invalid=False,
                rx_events=[
                    {"event": "rx", "phase": "seed", "node_namespace": "/SEED_abc_0"},
                    {"event": "rx", "phase": "health_window", "node_namespace": "/HEALTH_abc_1"},
                ],
            )
        ),
    )
    assert v_rt["rule_id"] == RULE_CROSS_RMW_ROUNDTRIP

    # 7. Malformed accepted + strict root-cause deduplication (3 Cyclone empty-string variants = 1 formal candidate!)
    ledger = UnifiedCandidateLedger(module_id="s5", run_id="r", cycle_id="c")
    for op_id in ("b2.str_len_zero", "b2.str_len_int32_max", "b2.str_len_uint32_max"):
        facts = producer.produce(
            _base_raw(
                operator_id=op_id,
                rmw="rmw_cyclonedds_cpp",
                rx_events=[
                    {"event": "rx", "phase": "seed", "value": "SEED_abc_0"},
                    {"event": "rx", "phase": "post_inject", "value": "", "repr": "''"},
                    {"event": "rx", "phase": "health_window", "value": "HEALTH_abc_1"},
                ],
            )
        )
        verdict = oracle.evaluate(None, facts)
        assert verdict["rule_id"] == RULE_MALFORMED_ACCEPTED
        ckey = derive_s5_candidate_key(facts, verdict)
        ledger.record({"operator_id": op_id, "rule_id": verdict["rule_id"]}, ckey)
    assert ledger.formal_root_cause_count == 1
    assert ledger.to_dict()["raw_anomaly_event_count"] == 3

    # 8. Tool failure (template not captured) -> inconclusive, NOT candidate
    v_inc = oracle.evaluate(None, producer.produce(_base_raw(template_captured=False, injected_packets=[])))
    assert v_inc["verdict"] == "inconclusive"
    assert v_inc["candidate_eligible"] is False


def test_artifact_diet_and_precondition_report():
    pre = PreconditionReport(checks=(PreconditionCheck("seed", True), PreconditionCheck("tpl", False, "no_tpl")))
    assert pre.passed is False
    assert pre.failure_reason == "no_tpl"

    sample = {
        "template": {"raw_hex": "deadbeef", "raw_sha256": "abc"},
        "injected_packets": [{"index": 0, "raw_hex": "cafebabe", "raw_sha256": "123"}],
    }
    slim = ArtifactDiet.apply(sample, keep_full=False)
    assert "raw_hex" not in slim["template"]
    assert "raw_hex" not in slim["injected_packets"][0]
    assert slim["artifact_diet_applied"] is True

    full = ArtifactDiet.apply(sample, keep_full=True)
    assert full["template"]["raw_hex"] == "deadbeef"
    assert full["artifact_diet_applied"] is False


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


def test_s5_continuous_evolution_checkpoint_resume_and_replay(tmp_path: Path):
    profile_path = Path(__file__).resolve().parents[1] / "config/s5_fuzz/profiles/s5-wire-cdr-long.json"
    profile = json.loads(profile_path.read_text())
    assert is_s5_profile(profile)

    # Plan-only run produces taxonomy_coverage.json >= 85%
    plan_report = run_s5_cycle(
        tmp_path / "plan",
        profile=profile,
        cycle_id="test-plan",
        run_id="run-plan",
        execute=False,
    )
    assert plan_report["budget"]["actual"] == 0
    assert plan_report["taxonomy_coverage"]["meets_85_pct_goal"] is True

    class _StubCarrier:
        def accepts(self, scenario):
            return scenario.target_id.startswith("wire.")

        def apply(self, scenario, prepared, *, execution):
            out = Path(execution["output_dir"])
            out.mkdir(parents=True, exist_ok=True)
            nonce = prepared["nonce"]
            mt = prepared["msg_type"]
            seed_ev = (
                {"event": "rx", "phase": "seed", "value": f"SEED_{nonce}_0"}
                if mt == "String"
                else {"event": "rx", "phase": "seed", "node_namespace": f"/SEED_{nonce}_0", "nested_type_name": f"SEED_{nonce}_0", "name": f"SEED_{nonce}_0", "node": f"/SEED_{nonce}_0", "frame_id": f"SEED_{nonce}_0", "type": 1, "dimensions": [1.25], "head_hex": f"SEED_{nonce}_0".encode().hex()}
            )
            health_ev = (
                {"event": "rx", "phase": "health_window", "value": f"HEALTH_{nonce}_1"}
                if mt == "String"
                else {"event": "rx", "phase": "health_window", "node_namespace": f"/HEALTH_{nonce}_1", "nested_type_name": f"HEALTH_{nonce}_1", "name": f"HEALTH_{nonce}_1", "node": f"/HEALTH_{nonce}_1", "frame_id": f"HEALTH_{nonce}_1", "type": 2, "dimensions": [777.25], "head_hex": f"HEALTH_{nonce}_1".encode().hex()}
            )
            raw = {
                "schema": "r2f.s5-wire-raw/v2",
                "mode": prepared.get("mode", "single_shot"),
                "target_id": scenario.target_id,
                "operator_id": prepared["operator_id"],
                "operator_chain": prepared.get("operator_chain", prepared["operator_id"]),
                "family": prepared["family"],
                "capabilities": prepared.get("capabilities", []),
                "rmw": execution["rmw"],
                "domain_id": execution["domain_id"],
                "msg_type": mt,
                "nonce": nonce,
                "expect_invalid": prepared["expect_invalid"],
                "template_captured": True,
                "template": {"raw_hex": "00112233", "raw_sha256": "abc"},
                "injected_packets": [{"index": 0, "submessage_kind": "DATA", "raw_hex": "aabb", "raw_sha256": "cafebabe"}],
                "rx_events": [
                    seed_ev,
                    {"event": "rx", "phase": "post_inject", "value": "BAD_STR", "repr": "'BAD_STR'"},
                    health_ev,
                ],
                "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            }
            raw_path = out / "raw.jsonl"
            raw_bytes = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
            raw_path.write_bytes(raw_bytes)
            return {"raw_path": str(raw_path), "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(), "raw": raw}

    mini_long = {
        **profile,
        "operators": ["b3.str_missing_nul_terminator"],
        "rmws": ["rmw_fastrtps_cpp"],
        "continuous_evolution": True,
        "checkpoint_every": 1,
        "budget": {"max_inputs": 3},
    }
    exec_report = run_s5_cycle(
        tmp_path / "exec1",
        profile=mini_long,
        cycle_id="test-exec",
        run_id="run-exec",
        execute=True,
        domain_id=140,
        seed=7,
        carrier=_StubCarrier(),
    )
    # 1 Depth-1 + 2 Depth-2+ evolved cases!
    assert exec_report["budget"]["depth1_executed"] == 1
    assert exec_report["budget"]["depth2_executed"] == 2
    assert Path(exec_report["checkpoint_path"]).exists()

    # Resume from checkpoint executes 2 more Depth-2+ cases seamlessly
    resumed = run_s5_cycle(
        tmp_path / "exec2",
        profile=mini_long,
        cycle_id="test-exec",
        run_id="run-exec2",
        execute=True,
        domain_id=150,
        seed=7,
        max_inputs=2,
        resume_from=Path(exec_report["checkpoint_path"]),
        carrier=_StubCarrier(),
    )
    assert resumed["budget"]["depth1_executed"] == 0
    assert resumed["budget"]["depth2_executed"] == 2

    # Replay a Depth-2+ composed capsule on a fresh domain and verify audit passes
    depth2_cap = Path(exec_report["results"][1]["capsule_path"])
    replay_res = replay_s5_capsule(depth2_cap, output_dir=tmp_path / "replay", domain_id=199, carrier=_StubCarrier())
    assert replay_res["status"] == "pass"
    assert replay_res["fresh_domain"] is True
    audit = audit_s5_replay(Path(replay_res["report_path"]))
    assert audit["valid"] is True


def test_s1_cross_rmw_profile_plan(tmp_path: Path):
    p = Path(__file__).resolve().parents[1] / "config/s1_fuzz/profiles/s1-cross-rmw-discovery.json"
    profile = json.loads(p.read_text())
    assert is_s1_cross_rmw_profile(profile)
    rep = run_s1_cross_rmw_cycle(
        tmp_path / "s1_xrmw",
        profile=profile,
        cycle_id="s1-xrmw-plan",
        run_id="run-xrmw",
        execute=False,
    )
    assert rep["budget"]["planned"] == 4
    assert Path(rep["taxonomy_coverage_path"]).exists()


def test_s5_persistent_turbo_batch_isolates_suspicious_step(tmp_path: Path):
    turbo_profile = json.loads(
        (Path(__file__).resolve().parents[1] / "config/s5_fuzz/profiles/s5-wire-cdr-turbo.json").read_text()
    )
    assert is_s5_profile(turbo_profile)

    class _StubTurboCarrier:
        def __init__(self):
            self.isolated_calls = 0

        def accepts(self, scenario):
            return scenario.target_id.startswith("wire.")

        def apply_batch_turbo(self, items, *, rmw, msg_type, domain_id, **kw):
            # Mark step 0..2 clean pass, step 3 suspicious (triggers automatic single-shot isolation!)
            steps = []
            for idx, it in enumerate(items[:4]):
                steps.append({
                    "step_index": idx,
                    "operator_chain": it["operator_chain"],
                    "packet_count": 1,
                    "health_ok": idx < 3,
                    "crashed": False,
                    "rss_delta_kb": 0 if idx < 3 else 70000,
                    "injected_delivery_count": 0,
                    "suspicious": idx == 3,
                })
            return {"schema": "r2f.s5-turbo-batch/v1", "template_captured": True, "steps": steps}

        def apply(self, scenario, prepared, *, execution):
            self.isolated_calls += 1
            out = Path(execution["output_dir"])
            out.mkdir(parents=True, exist_ok=True)
            nonce = prepared["nonce"]
            mt = prepared["msg_type"]
            raw = {
                "schema": "r2f.s5-wire-raw/v2",
                "mode": "single_shot",
                "target_id": scenario.target_id,
                "operator_id": prepared["operator_id"],
                "operator_chain": prepared["operator_chain"],
                "family": prepared["family"],
                "capabilities": prepared["capabilities"],
                "rmw": execution["rmw"],
                "domain_id": execution["domain_id"],
                "msg_type": mt,
                "nonce": nonce,
                "expect_invalid": True,
                "template_captured": True,
                "injected_packets": [{"index": 0, "submessage_kind": "DATA", "raw_sha256": "beef"}],
                "rx_events": [
                    {"event": "rx", "phase": "seed", "node": f"/SEED_{nonce}_0", "frame_id": f"SEED_{nonce}_0", "name": f"SEED_{nonce}_0", "node_namespace": f"/SEED_{nonce}_0", "nested_type_name": f"SEED_{nonce}_0", "type": 1, "dimensions": [1.25], "head_hex": f"SEED_{nonce}_0".encode().hex()},
                ],
                "proc_metrics": {"rss_delta_kb": 70000, "fd_delta": 0},
                "subscriber_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            }
            rp = out / "raw.jsonl"
            rb = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
            rp.write_bytes(rb)
            return {"raw_path": str(rp), "raw_sha256": hashlib.sha256(rb).hexdigest(), "raw": raw}

    stub = _StubTurboCarrier()
    rep = run_s5_cycle(
        tmp_path / "turbo",
        profile={**turbo_profile, "budget": {"max_inputs": 4}},
        cycle_id="tb",
        run_id="rtb",
        execute=True,
        domain_id=145,
        seed=11,
        carrier=stub,
    )
    assert rep["budget"]["turbo_batches_executed"] == 1
    assert rep["budget"]["turbo_steps_executed"] == 4
    assert rep["budget"]["turbo_isolated_confirmations"] == 1
    assert stub.isolated_calls == 1
    assert rep["formal_root_cause_count"] == 1
    assert Path(rep["results"][-1]["capsule_path"]).exists()

