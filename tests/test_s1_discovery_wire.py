"""Fast offline unit tests for S1_DISCOVERY_MATCHING_GRAPH SPDP/SEDP wire & ROS graph conformance (marked s1_fast; < 5s)."""

from __future__ import annotations

import hashlib
import json
import random
import struct
from pathlib import Path

import pytest

from r2f.core.registry import Registry
from r2f.core.taxonomy import compute_taxonomy_coverage, list_capabilities
from r2f.modules.s1.discovery_fuzz import (
    RULE_DISC_CRASH,
    RULE_DISC_CROSS_RMW_DIFF,
    RULE_DISC_GRAPH_ERROR,
    RULE_DISC_HANG_SPIN,
    RULE_DISC_ILLEGAL_MATCH,
    RULE_DISC_RESOURCE_SPIKE,
    RULE_DISC_STALE_GHOST,
    S1DiscoveryFactProducer,
    S1DiscoveryOracle,
    S1_DISC_OPERATORS,
    S1_GRAPH_PROJECTION_TARGET,
    S1_WIRE_DISCOVERY_TARGET,
    audit_s1_disc_replay,
    build_s1_disc_plan,
    evaluate_s1_disc_cross_rmw_differential,
    generate_s1_evolved_case,
    is_s1_disc_capsule,
    is_s1_disc_profile,
    is_s1_disc_replay_report,
    materialize_s1_discovery_packets,
    register_s1_discovery,
    replay_s1_disc_capsule,
    run_s1_disc_cycle,
)
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s3.module import register as register_s3
from r2f.modules.s5.module import register as register_s5
from r2f.runtime.rtps_discovery_carrier import (
    ENTITY_PARTICIPANT,
    ENTITY_SEDP_PUB_READER,
    ENTITY_SEDP_PUB_WRITER,
    ENTITY_SPDP_READER,
    ENTITY_SPDP_WRITER,
    PID_BUILTIN_ENDPOINT_SET,
    PID_ENDPOINT_GUID,
    PID_METATRAFFIC_UNICAST_LOCATOR,
    PID_PARTICIPANT_GUID,
    PID_PARTICIPANT_LEASE_DURATION,
    PID_PROTOCOL_VERSION,
    PID_RELIABILITY,
    PID_TOPIC_NAME,
    PID_TYPE_NAME,
    PID_VENDORID,
    build_rtps_builtin_data_packet,
    cdr_string_param,
    encode_parameter_list,
    extract_metatraffic_unicast_port,
    parse_parameter_list,
    parse_rtps_builtin_packet,
)

pytestmark = pytest.mark.s1_fast


def _make_spdp_template(prefix: bytes, meta_port: int = 7412):
    locator = struct.pack("<iI", 1, meta_port) + (b"\x00" * 12) + b"\x7f\x00\x00\x01"
    pl = encode_parameter_list([
        (PID_PROTOCOL_VERSION, struct.pack("<BBH", 2, 3, 0)),
        (PID_VENDORID, struct.pack("<BBH", 1, 15, 0)),
        (PID_PARTICIPANT_GUID, prefix + ENTITY_PARTICIPANT),
        (PID_BUILTIN_ENDPOINT_SET, struct.pack("<I", 0x00000C3F)),
        (PID_PARTICIPANT_LEASE_DURATION, struct.pack("<iI", 20, 0)),
        (PID_METATRAFFIC_UNICAST_LOCATOR, locator),
    ])
    pkt = build_rtps_builtin_data_packet(
        protocol_header_prefix=b"RTPS\x02\x03\x01\x0f",
        sender_guid_prefix=prefix,
        dest_guid_prefix=None,
        reader_entity_id=ENTITY_SPDP_READER,
        writer_entity_id=ENTITY_SPDP_WRITER,
        seq_num=1,
        pl_body=pl,
    )
    tpl = parse_rtps_builtin_packet(pkt, src_port=45000, dst_port=7400)
    assert tpl is not None
    return tpl


def _make_sedp_template(prefix: bytes, dest_prefix: bytes):
    pl = encode_parameter_list([
        (PID_ENDPOINT_GUID, prefix + b"\x00\x00\x11\x03"),
        (PID_PARTICIPANT_GUID, prefix + ENTITY_PARTICIPANT),
        (PID_TOPIC_NAME, cdr_string_param(b"rt/r2f_s1_base_test")),
        (PID_TYPE_NAME, cdr_string_param(b"std_msgs::msg::dds_::String_")),
        (PID_RELIABILITY, struct.pack("<III", 2, 0, 0)),
    ])
    pkt = build_rtps_builtin_data_packet(
        protocol_header_prefix=b"RTPS\x02\x03\x01\x0f",
        sender_guid_prefix=prefix,
        dest_guid_prefix=dest_prefix,
        reader_entity_id=ENTITY_SEDP_PUB_READER,
        writer_entity_id=ENTITY_SEDP_PUB_WRITER,
        seq_num=1,
        pl_body=pl,
        append_heartbeat=True,
        heartbeat_count=3,
    )
    tpl = parse_rtps_builtin_packet(pkt, src_port=45001, dst_port=7412)
    assert tpl is not None
    return tpl


def test_spdp_sedp_parameter_list_and_packet_roundtrip():
    obs_prefix = b"\x01\x0f\x10\x20" + (b"\xaa" * 8)
    peer_prefix = b"\x01\x0f\x30\x40" + (b"\xbb" * 8)

    obs_spdp = _make_spdp_template(obs_prefix, meta_port=39912)
    assert obs_spdp.guid_prefix == obs_prefix
    assert obs_spdp.writer_entity_id == ENTITY_SPDP_WRITER
    assert extract_metatraffic_unicast_port(obs_spdp.parameters, 7410) == 39912

    peer_sedp = _make_sedp_template(peer_prefix, obs_prefix)
    assert peer_sedp.guid_prefix == peer_prefix
    assert peer_sedp.writer_entity_id == ENTITY_SEDP_PUB_WRITER
    pids = [pid for pid, _ in parse_parameter_list(peer_sedp.pl_body)]
    assert PID_TOPIC_NAME in pids and PID_ENDPOINT_GUID in pids


def test_all_s1_operators_and_depth2_evolution_cover_100_pct_taxonomy():
    obs_spdp = _make_spdp_template(b"\x01\x0f" + b"\x11" * 10, meta_port=39910)
    peer_spdp = _make_spdp_template(b"\x01\x0f" + b"\x22" * 10, meta_port=39912)
    peer_sedp = _make_sedp_template(peer_spdp.guid_prefix, obs_spdp.guid_prefix)

    families = {op.family for op in S1_DISC_OPERATORS.values()}
    assert families == {"S1.B1", "S1.B3", "S1.B4"}
    assert len(S1_DISC_OPERATORS) >= 24

    covered_caps: set[str] = set()
    for op_id, op in S1_DISC_OPERATORS.items():
        covered_caps.update(op.capabilities)
        pkts = materialize_s1_discovery_packets(
            obs_spdp=obs_spdp,
            peer_spdp=peer_spdp,
            peer_sedp=peer_sedp,
            synth_topic="/r2f_s1_synth_unit",
            mutation_spec={"operator_id": op_id},
        )
        if op.mode == "wire_discovery":
            real_pkts = [p for p in pkts if "bytes" in p]
            assert len(real_pkts) >= 1
            assert all(p["bytes"].startswith(b"RTPS") for p in real_pkts)
        else:
            assert pkts == []

    all_s1_caps = set(list_capabilities("s1").keys())
    assert len(all_s1_caps) == 16
    assert covered_caps == all_s1_caps

    cov = compute_taxonomy_coverage("s1", covered_caps, scope="executed")
    assert cov["capability_coverage_pct"] == 100.0
    assert cov["weighted_coverage_pct"] == 100.0
    assert cov["meets_80_pct_goal"] is True
    assert cov["meets_85_pct_goal"] is True

    rng = random.Random(2026)
    for idx in range(30):
        evo = generate_s1_evolved_case(
            rng,
            evolution_index=idx,
            rmws=["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"],
            seed=2026,
        )
        assert evo["depth"] == 2
        pkts = materialize_s1_discovery_packets(
            obs_spdp=obs_spdp,
            peer_spdp=peer_spdp,
            peer_sedp=peer_sedp,
            synth_topic="/r2f_s1_synth_evo",
            mutation_spec=evo["mutation_spec"],
        )
        assert len(pkts) >= 2


def test_shared_registry_coexistence_preserves_frozen_s1_catalog():
    reg = Registry()
    s1_mod = register_s1(reg)
    s1_disc = register_s1_discovery(reg)
    register_s3(reg)
    register_s5(reg)

    assert len(s1_mod.targets) == 4
    assert set(s1_disc.targets.keys()) == {S1_WIRE_DISCOVERY_TARGET, S1_GRAPH_PROJECTION_TARGET}
    lineage = reg.get_rule_lineage(S1_WIRE_DISCOVERY_TARGET, RULE_DISC_CRASH)
    assert lineage["module_id"] == "s1.discovery"
    assert lineage["taxonomy"] == "DDS_three.S1_DISCOVERY_MATCHING_GRAPH"


def test_s1_discovery_oracle_rules_precondition_gating_and_differential():
    fp = S1DiscoveryFactProducer()
    oracle = S1DiscoveryOracle()

    def _base_raw(**overrides):
        rec = {
            "schema": "r2f.s1-discovery-raw/v1",
            "mode": "wire_discovery",
            "target_id": S1_WIRE_DISCOVERY_TARGET,
            "operator_id": "s1.b1.spdp_duplicate_local_guid",
            "operator_chain": "s1.b1.spdp_duplicate_local_guid",
            "family": "S1.B1",
            "capabilities": ["S1.B1.spdp_guid_uniqueness"],
            "nonce": "n1",
            "rmw": "rmw_fastrtps_cpp",
            "peer_rmw": "rmw_fastrtps_cpp",
            "domain_id": 140,
            "obs_spdp_captured": True,
            "peer_spdp_captured": True,
            "peer_sedp_captured": True,
            "injected_packets": [{"index": 0, "kind": "SPDP", "port": 7400, "size": 120, "raw_sha256": "abc"}],
            "rx_events": [
                {"event": "rx", "value": "SEED_n1_0"},
                {"event": "rx", "value": "HEALTH_n1_0"},
            ],
            "seed_info": {"matched": 1, "mismatch_matched": 0},
            "graph_snapshots": {
                "pre": {"synth_topic_visible": False, "synth_pub_count": 0, "topics": [["/r2f_s1_base_n1", ["std_msgs/msg/String"]]]},
                "mid": {"synth_topic_visible": True, "synth_pub_count": 1, "topics": []},
                "post": {"synth_topic_visible": False, "synth_pub_count": 0, "topics": [["/r2f_s1_base_n1", ["std_msgs/msg/String"]]]},
            },
            "proc_metrics": {"rss_delta_kb": 128, "fd_delta": 0, "cpu_delta_ticks": 3},
            "observer_exit": {"returncode": 0, "signal_name": None, "timed_out": False},
            "peer_exit": {"returncode": 0, "signal_name": None},
        }
        rec.update(overrides)
        return rec

    # Clean pass
    f_pass = fp.produce(_base_raw())
    v_pass = oracle.evaluate(None, f_pass)
    assert v_pass["verdict"] == "pass" and v_pass["candidate_eligible"] is False

    # Precondition failure -> strictly inconclusive, never candidate
    f_inc = fp.produce(_base_raw(obs_spdp_captured=False, injected_packets=[]))
    v_inc = oracle.evaluate(None, f_inc)
    assert v_inc["verdict"] == "inconclusive" and v_inc["candidate_eligible"] is False

    # Positive control mid projection missing -> inconclusive
    f_mid_miss = fp.produce(_base_raw(
        expect_synth_visible_mid=True,
        graph_snapshots={"mid": {"synth_topic_visible": False, "synth_pub_count": 0}, "post": {"synth_topic_visible": False, "synth_pub_count": 0}},
    ))
    v_mid_miss = oracle.evaluate(None, f_mid_miss)
    assert v_mid_miss["verdict"] == "inconclusive"

    # 1. Crash
    v_crash = oracle.evaluate(None, fp.produce(_base_raw(observer_exit={"returncode": -11, "signal_name": "SIGSEGV", "timed_out": False})))
    assert v_crash["rule_id"] == RULE_DISC_CRASH and v_crash["candidate_eligible"] is True

    # 2. Hang / Spinlock
    v_spin = oracle.evaluate(None, fp.produce(_base_raw(proc_metrics={"rss_delta_kb": 0, "fd_delta": 0, "cpu_delta_ticks": 52})))
    assert v_spin["rule_id"] == RULE_DISC_HANG_SPIN

    # 3. Graph API exception
    v_gerr = oracle.evaluate(None, fp.produce(_base_raw(graph_snapshots={"post": {"graph_error": "RCLError: bad topic", "topics": []}})))
    assert v_gerr["rule_id"] == RULE_DISC_GRAPH_ERROR

    # 4. Resource spike
    v_rss = oracle.evaluate(None, fp.produce(_base_raw(proc_metrics={"rss_delta_kb": 90000, "fd_delta": 0, "cpu_delta_ticks": 2})))
    assert v_rss["rule_id"] == RULE_DISC_RESOURCE_SPIKE

    # 5. Stale ghost after dispose
    v_ghost = oracle.evaluate(None, fp.produce(_base_raw(
        expect_synth_cleared_post=True,
        graph_snapshots={"post": {"synth_topic_visible": True, "synth_pub_count": 1, "topics": []}},
    )))
    assert v_ghost["rule_id"] == RULE_DISC_STALE_GHOST

    # 6. Illegal match
    v_illegal = oracle.evaluate(None, fp.produce(_base_raw(seed_info={"matched": 1, "mismatch_matched": 1})))
    assert v_illegal["rule_id"] == RULE_DISC_ILLEGAL_MATCH

    # 7. Cross-RMW differential
    diffs = evaluate_s1_disc_cross_rmw_differential([
        {"operator_id": "s1.b3.sedp_topic_invalid_utf8_no_nul", "family": "S1.B3", "target_id": S1_GRAPH_PROJECTION_TARGET, "rmw": "rmw_fastrtps_cpp", "facts": {"preconditions_passed": True}, "verdict": v_pass},
        {"operator_id": "s1.b3.sedp_topic_invalid_utf8_no_nul", "family": "S1.B3", "target_id": S1_GRAPH_PROJECTION_TARGET, "rmw": "rmw_cyclonedds_cpp", "facts": {"preconditions_passed": True}, "verdict": v_gerr},
    ])
    assert len(diffs) == 1 and diffs[0]["rule_id"] == RULE_DISC_CROSS_RMW_DIFF


class _MockS1DiscoveryCarrier:
    carrier_id = "mock_s1_discovery"

    def accepts(self, scenario) -> bool:
        return True

    def apply(self, scenario, prepared, *, execution):
        out_dir = Path(execution["output_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        nonce = prepared["nonce"]
        op_id = prepared["operator_id"]
        rmw = execution["rmw"]

        trigger_ghost = (op_id == "s1.b3.pdp_edp_dispose_race_interleave" and rmw == "rmw_fastrtps_cpp")
        raw_data = {
            "schema": "r2f.s1-discovery-raw/v1",
            "mode": prepared.get("mode", "wire_discovery"),
            "target_id": scenario.target_id,
            "operator_id": op_id,
            "operator_chain": prepared.get("operator_chain", op_id),
            "family": prepared["family"],
            "capabilities": list(prepared.get("capabilities", [])),
            "expect_synth_visible_mid": bool(prepared.get("expect_synth_visible_mid", False)),
            "expect_synth_cleared_post": bool(prepared.get("expect_synth_cleared_post", False)),
            "expect_invalid_sedp_rejected": bool(prepared.get("expect_invalid_sedp_rejected", False)),
            "nonce": nonce,
            "rmw": rmw,
            "peer_rmw": execution.get("peer_rmw", rmw),
            "domain_id": execution["domain_id"],
            "obs_spdp_captured": True,
            "peer_spdp_captured": True,
            "peer_sedp_captured": True,
            "injected_packets": [{"index": 0, "kind": "SPDP", "port": 7400, "size": 96, "raw_sha256": "111", "raw_hex": "aa" * 96}],
            "rx_events": [
                {"event": "rx", "value": f"SEED_{nonce}_0"},
                {"event": "rx", "value": f"HEALTH_{nonce}_0"},
            ],
            "seed_info": {"matched": 1, "mismatch_matched": 0},
            "graph_snapshots": {
                "mid": {"synth_topic_visible": True, "synth_pub_count": 1, "topics": []},
                "post": {
                    "synth_topic_visible": trigger_ghost,
                    "synth_pub_count": 1 if trigger_ghost else 0,
                    "topics": [[f"/r2f_s1_base_{nonce}", ["std_msgs/msg/String"]]],
                },
            },
            "proc_metrics": {"rss_delta_kb": 64, "fd_delta": 0, "cpu_delta_ticks": 2},
            "observer_exit": {"returncode": 0, "signal_name": None, "timed_out": False, "stderr_tail": ""},
            "peer_exit": {"returncode": 0, "signal_name": None, "stderr_tail": ""},
        }
        raw_path = out_dir / "raw.jsonl"
        rb = (json.dumps(raw_data, sort_keys=True) + "\n").encode("utf-8")
        raw_path.write_bytes(rb)
        return {"raw_path": str(raw_path), "raw_sha256": hashlib.sha256(rb).hexdigest(), "raw": raw_data}


def test_s1_disc_cycle_evolution_checkpoint_and_fresh_domain_replay(tmp_path: Path):
    profile = json.loads(Path("config/s1_fuzz/profiles/s1-discovery-wire-long.json").read_text())
    assert is_s1_disc_profile(profile)
    plan = build_s1_disc_plan(profile, seed=42)
    assert len(plan) >= 50

    mini_profile = {
        **profile,
        "operators": [
            "s1.b1.spdp_control_announce_dispose",
            "s1.b3.pdp_edp_dispose_race_interleave",
        ],
        "budget": {"max_inputs": 6, "max_seconds": 30},
    }
    mock_carrier = _MockS1DiscoveryCarrier()

    # Run first 3 cases, then resume from checkpoint to complete 6 cases (4 Depth-1 + 2 Depth-2)
    c1_dir = tmp_path / "c1"
    rep1 = run_s1_disc_cycle(
        c1_dir,
        profile=mini_profile,
        cycle_id="s1-unit-1",
        run_id="run-unit",
        execute=True,
        domain_id=140,
        seed=99,
        max_inputs=3,
        carrier=mock_carrier,
    )
    assert rep1["budget"]["actual"] == 3
    ckpt_path = Path(rep1["checkpoint_path"])
    assert ckpt_path.is_file()

    c2_dir = tmp_path / "c2"
    rep2 = run_s1_disc_cycle(
        c2_dir,
        profile=mini_profile,
        cycle_id="s1-unit-2",
        run_id="run-unit",
        execute=True,
        domain_id=145,
        seed=99,
        max_inputs=4,
        resume_from=ckpt_path,
        carrier=mock_carrier,
    )
    assert rep2["budget"]["depth1_executed"] == 1
    assert rep2["budget"]["depth2_executed"] == 3

    # Verify candidate capsule replay & --verify audit on fresh domain
    ledger = json.loads((c1_dir / "candidate_ledger.json").read_text())
    assert ledger["formal_root_cause_count"] == 1
    cap_path = Path(ledger["formal_candidates"][0]["capsule_path"])
    assert is_s1_disc_capsule(cap_path)

    replay_dir = tmp_path / "replay"
    r_rep = replay_s1_disc_capsule(cap_path, output_dir=replay_dir, domain_id=199, carrier=mock_carrier)
    assert r_rep["status"] == "pass"
    assert r_rep["fresh_domain"] is True
    assert is_s1_disc_replay_report(Path(r_rep["report_path"]))

    audit = audit_s1_disc_replay(Path(r_rep["report_path"]))
    assert audit["valid"] is True
    assert audit["rule_id"] == RULE_DISC_STALE_GHOST
