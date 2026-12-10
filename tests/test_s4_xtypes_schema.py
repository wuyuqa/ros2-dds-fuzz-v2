"""Fast offline unit tests for S4_TYPE_SCHEMA_XTYPES and S1+S3+S4+S5+S8 5-module unified suite (< 5s)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import pytest

from r2f.core.registry import Registry
from r2f.core.taxonomy import (
    ACTIVE_FIVE_MODULES,
    ACTIVE_IMPLEMENTED_MODULES,
    ALL_DDS_THREE_L2_BUG_COUNTS,
    compute_global_taxonomy_rollup,
    compute_taxonomy_coverage,
    list_capabilities,
)
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s3.module import register as register_s3
from r2f.modules.s4.facts import S4FactProducer
from r2f.modules.s4.module import register as register_s4
from r2f.modules.s4.mutators import S4_OPERATORS
from r2f.modules.s4.oracles import (
    RULE_XTYPES_CRASH,
    RULE_XTYPES_FALSE_MATCH,
    RULE_XTYPES_GRAPH_INTROSPECTION,
    RULE_XTYPES_HANG,
    RULE_XTYPES_RESOURCE_SPIKE,
    RULE_XTYPES_SCHEMA_BYPASS,
    S4Oracle,
    evaluate_s4_cross_rmw_differential,
)
from r2f.modules.s4.runner import (
    audit_s4_replay,
    build_s4_plan,
    replay_s4_capsule,
    run_s4_cycle,
)
from r2f.modules.s5.module import register as register_s5
from r2f.modules.s8.module import register as register_s8
from r2f.runtime.xtypes_schema_carrier import (
    build_typelookup_packet,
    build_xtypes_type_information,
    encode_data_representation_pid,
    encode_pl_cdr2_member,
    encode_type_consistency_pid,
)

pytestmark = pytest.mark.s4
REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeS4Carrier:
    carrier_id = "xtypes_schema_loopback"

    def __init__(self, handler=None):
        self._handler = handler

    def accepts(self, scenario) -> bool:
        return scenario.carrier == self.carrier_id

    def apply(self, scenario, prepared, *, execution):
        out_dir = Path(execution["output_dir"])
        out_dir.mkdir(parents=True, exist_ok=True)
        if self._handler is not None:
            raw = self._handler(scenario, prepared, execution)
        else:
            gtd_reqs = list((prepared.get("mutation_spec") or {}).get("peer_config", {}).get("gtd_requests") or [])
            gtd_res = [
                {
                    "tag": r.get("tag", "gtd"),
                    "requested_type_name": r.get("type_name", ""),
                    "requested_type_hash": r.get("type_hash", "RIHS01_" + ("a" * 64)),
                    "timed_out": False,
                    "successful": not bool(r.get("expect_reject", False)),
                    "returned_type_name": r.get("type_name", "rcl_interfaces/msg/ParameterValue"),
                    "failure_reason": "rejected" if r.get("expect_reject") else "",
                    "expect_reject": bool(r.get("expect_reject", False)),
                }
                for r in gtd_reqs
            ]
            raw = {
                "rmw": execution["rmw"],
                "peer_rmw": execution.get("peer_rmw") or execution["rmw"],
                "domain_id": execution["domain_id"],
                "target_ready": True,
                "seed_ready": True,
                "matched_base": 1,
                "templates_captured": True,
                "wire_packet_count": 3,
                "wire_receipts": [{"kind": "SEDP_PUB_XTYPES", "dst_port": 7410, "len": 160, "sha256": "ab" * 32}],
                "gtd_results": gtd_res,
                "gtd_health_ok": True,
                "peer_errors": [],
                "target_rc": 0,
                "target_signal": None,
                "target_timed_out": False,
                "target_summary": {
                    "base_rx": ["SEED_0", "HEALTH_0", "HEALTH_1"],
                    "test_rx": [],
                    "complex_rx": 3,
                    "desc_rx": [],
                    "test_sub_matched": [],
                    "out_pub_matched": [["out_pub", 1, 1, 1]],
                    "incompat_qos": [],
                    "incompat_type": [],
                    "unhandled_errors": [],
                    "graph_snapshot": {
                        "topic_count": 5,
                        "endpoints": [
                            {
                                "role": "sub",
                                "topic": prepared["test_topic"],
                                "type": "std_msgs/msg/String",
                                "type_hash": "RIHS01_" + ("d" * 64),
                                "node": "s4_target",
                            }
                        ],
                        "graph_errors": [],
                    },
                },
                "proc_pre": {"VmRSS": 64000, "VmSize": 420000, "fd_count": 120},
                "proc_peak": {"VmRSS": 64500, "VmSize": 421000, "fd_count": 122},
            }
        raw_path = out_dir / "s4_xtypes_raw.json"
        raw_bytes = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "carrier_id": self.carrier_id,
            "raw_path": str(raw_path),
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "raw": raw,
        }


def test_s4_registry_coexistence_9375_taxonomy_and_5mod_147_rollup():
    reg = Registry()
    register_s1(reg)
    register_s3(reg)
    s4_mod = register_s4(reg)
    register_s5(reg)
    register_s8(reg)
    assert s4_mod.id == "s4"
    assert set(ACTIVE_FIVE_MODULES) == {"s1", "s3", "s4", "s5", "s8"}
    assert "s4" in ACTIVE_IMPLEMENTED_MODULES
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS[m] for m in ACTIVE_FIVE_MODULES) == 147
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS.values()) == 196

    all_s4_caps = list_capabilities("s4")
    assert len(all_s4_caps) == 16
    assert all_s4_caps["S4.B1.offline_idl_codegen_cli"].blackbox_public is False

    op_caps = {c for op in S4_OPERATORS.values() for c in op.capabilities}
    assert len(op_caps) == 15
    assert "S4.B1.offline_idl_codegen_cli" not in op_caps

    cov = compute_taxonomy_coverage("s4", op_caps)
    assert cov["covered_capabilities"] == 15
    assert cov["total_capabilities"] == 16
    assert cov["capability_coverage_pct"] == 93.75
    assert cov["weighted_coverage_pct"] == 93.75
    assert cov["meets_85_pct_goal"] is True

    mod_reports = {
        m: compute_taxonomy_coverage(
            m,
            {cid for cid, cap in list_capabilities(m).items() if cap.blackbox_public},
        )
        for m in ACTIVE_FIVE_MODULES
    }
    rollup = compute_global_taxonomy_rollup(mod_reports)
    s5_sum = rollup["active_5module_summary"]
    assert s5_sum["historical_bug_denominator"] == 147
    assert s5_sum["covered_capabilities"] == 90
    assert s5_sum["total_capabilities"] == 91
    assert s5_sum["weighted_coverage_pct"] >= 95.0
    assert rollup["full_dds_three_8module_summary"]["total_historical_bug_denominator"] == 196
    assert rollup["full_dds_three_8module_summary"]["global_weighted_coverage_of_196_pct"] >= 72.0


def test_s4_xtypes_wire_encoders_authentic_xcdr2_layout():
    ti = build_xtypes_type_information()
    # Authentic OMG DDS-XTypes v1.3 TypeInformation for 0-dep minimal+complete is 100 bytes (4B DHEADER=96 + 2x48B)
    assert len(ti) == 100
    outer_dh, em1, next1 = struct.unpack("<III", ti[:12])
    assert outer_dh == 96
    assert em1 == 0x40001001
    assert next1 == 40

    unk = encode_pl_cdr2_member(0x0FFF, b"\x11\x22\x33\x44", must_understand=True, lc=4)
    em_u, nx_u = struct.unpack("<II", unk[:8])
    assert (em_u & 0x80000000) != 0
    assert (em_u & 0x0FFFFFFF) == 0x0FFF
    assert nx_u == 4

    assert len(encode_data_representation_pid([1])) == 8
    assert len(encode_type_consistency_pid(0, force_type_validation=True)) == 8
    tl_pkt = build_typelookup_packet(
        protocol_header_prefix=b"RTPS\x02\x03\x01\x0f",
        sender_guid_prefix=b"\x01" * 12,
        dest_guid_prefix=b"\x02" * 12,
        is_reply=False,
        mode="get_deps_self_cycle",
    )
    assert tl_pkt.startswith(b"RTPS")
    assert b"\x00\x03\x00\xc3" in tl_pkt


def test_s4_precondition_gate_and_7_oracle_rules():
    fp = S4FactProducer()
    oracle = S4Oracle()

    # Precondition failure -> strictly inconclusive, never candidate_eligible
    inc_facts = fp.produce({"raw": {"target_ready": False, "seed_ready": False}})
    inc_v = oracle.evaluate(None, inc_facts)
    assert inc_v["verdict"] == "inconclusive"
    assert inc_v["candidate_eligible"] is False

    base_raw = {
        "rmw": "rmw_fastrtps_cpp",
        "target_ready": True,
        "seed_ready": True,
        "templates_captured": True,
        "wire_packet_count": 3,
        "gtd_health_ok": True,
        "peer_errors": [],
        "target_rc": 0,
        "target_signal": None,
        "target_timed_out": False,
        "test_topic": "/s4/test",
        "mutation_spec": {"wire_steps": [{"kind": "spdp_announce"}]},
        "target_summary": {
            "base_rx": ["HEALTH_0"],
            "test_rx": [],
            "test_sub_matched": [],
            "out_pub_matched": [],
            "incompat_qos": [],
            "incompat_type": [],
            "unhandled_errors": [],
            "graph_snapshot": {"endpoints": [], "graph_errors": []},
        },
        "proc_pre": {"VmRSS": 50000, "VmSize": 300000, "fd_count": 100},
        "proc_peak": {"VmRSS": 51000, "VmSize": 301000, "fd_count": 101},
    }

    # 1. Crash
    r_crash = {**base_raw, "target_rc": -11, "target_signal": "SIGSEGV"}
    assert oracle.evaluate(None, fp.produce({"raw": r_crash}))["rule_id"] == RULE_XTYPES_CRASH

    # 2. Hang
    r_hang = {**base_raw, "target_timed_out": True}
    assert oracle.evaluate(None, fp.produce({"raw": r_hang}))["rule_id"] == RULE_XTYPES_HANG

    # 3. Resource spike
    r_mem = {**base_raw, "proc_peak": {"VmRSS": 150000, "VmSize": 301000, "fd_count": 101}}
    assert oracle.evaluate(None, fp.produce({"raw": r_mem}))["rule_id"] == RULE_XTYPES_RESOURCE_SPIKE

    # 4. Schema must_understand bypass
    r_mu = {
        **base_raw,
        "oracle_expectations": {"expect_must_understand_reject": True},
        "target_summary": {
            **base_raw["target_summary"],
            "test_rx": ["BYPASSED"],
            "test_sub_matched": [["test_sub", 1, 1, 1]],
        },
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_mu}))["rule_id"] == RULE_XTYPES_SCHEMA_BYPASS

    # 5. Conflicting RIHS01 false match
    r_rihs = {
        **base_raw,
        "oracle_expectations": {"expect_rihs01_mismatch_reject": True},
        "target_summary": {
            **base_raw["target_summary"],
            "test_rx": ["FALSE_MATCH"],
            "test_sub_matched": [["test_sub", 1, 1, 1]],
        },
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_rihs}))["rule_id"] == RULE_XTYPES_FALSE_MATCH

    # 6. GetTypeDescription mismatched type_name accepted
    r_gtd = {
        **base_raw,
        "gtd_results": [
            {
                "tag": "mismatch",
                "requested_type_name": "std_msgs/msg/String",
                "requested_type_hash": "RIHS01_" + ("1" * 64),
                "timed_out": False,
                "successful": True,
                "returned_type_name": "rcl_interfaces/msg/ParameterValue",
                "expect_reject": True,
            }
        ],
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_gtd}))["rule_id"] == RULE_XTYPES_GRAPH_INTROSPECTION

    # 7. Cross-RMW differential
    diffs = evaluate_s4_cross_rmw_differential([
        {
            "depth": 1,
            "operator_id": "b4_sedp_type_info_emheader_must_understand_unknown",
            "target_id": "xtypes.schema_evolution_and_introspection.fuzz_v1",
            "family": "S4.B4",
            "rmw": "rmw_fastrtps_cpp",
            "facts": {"preconditions_passed": True},
            "verdict": {"verdict": "anomaly", "rule_id": RULE_XTYPES_SCHEMA_BYPASS, "failure_bucket": "b"},
        },
        {
            "depth": 1,
            "operator_id": "b4_sedp_type_info_emheader_must_understand_unknown",
            "target_id": "xtypes.schema_evolution_and_introspection.fuzz_v1",
            "family": "S4.B4",
            "rmw": "rmw_cyclonedds_cpp",
            "facts": {"preconditions_passed": True},
            "verdict": {"verdict": "pass", "rule_id": None, "failure_bucket": "none"},
        },
    ])
    assert len(diffs) == 1


def test_s4_cycle_evolution_checkpoint_diet_and_fresh_domain_replay(tmp_path):
    profile = json.loads((REPO_ROOT / "config/s4_fuzz/profiles/s4-xtypes-schema-long.json").read_text())
    plan = build_s4_plan(profile)
    assert len(plan) == len(S4_OPERATORS) * 2

    def _custom_handler(scenario, prepared, execution):
        is_hit = (
            prepared["operator_id"] == "b4_sedp_type_info_emheader_must_understand_unknown"
            and execution["rmw"] == "rmw_fastrtps_cpp"
        )
        gtd_reqs = list((prepared.get("mutation_spec") or {}).get("peer_config", {}).get("gtd_requests") or [])
        gtd_res = [
            {
                "tag": r.get("tag", "gtd"),
                "requested_type_name": r.get("type_name", ""),
                "requested_type_hash": r.get("type_hash", "RIHS01_" + ("a" * 64)),
                "timed_out": False,
                "successful": not bool(r.get("expect_reject", False)),
                "returned_type_name": r.get("type_name", "rcl_interfaces/msg/ParameterValue"),
                "expect_reject": bool(r.get("expect_reject", False)),
            }
            for r in gtd_reqs
        ]
        return {
            "rmw": execution["rmw"],
            "peer_rmw": execution.get("peer_rmw") or execution["rmw"],
            "domain_id": execution["domain_id"],
            "target_ready": True,
            "seed_ready": True,
            "matched_base": 1,
            "templates_captured": True,
            "wire_packet_count": 3,
            "gtd_results": gtd_res,
            "gtd_health_ok": True,
            "peer_errors": [],
            "target_rc": 0,
            "target_signal": None,
            "target_timed_out": False,
            "target_summary": {
                "base_rx": ["HEALTH_0"],
                "test_rx": ["BYPASS"] if is_hit else [],
                "complex_rx": 3,
                "desc_rx": [],
                "test_sub_matched": [["test_sub", 1, 1, 1]] if is_hit else [],
                "out_pub_matched": [],
                "incompat_qos": [],
                "incompat_type": [],
                "unhandled_errors": [],
                "graph_snapshot": {"endpoints": [], "graph_errors": []},
            },
            "proc_pre": {"VmRSS": 50000, "VmSize": 300000, "fd_count": 100},
            "proc_peak": {"VmRSS": 50500, "VmSize": 300500, "fd_count": 101},
        }

    carrier = _FakeS4Carrier(handler=_custom_handler)
    cyc_dir = tmp_path / "cyc"
    rep = run_s4_cycle(
        cyc_dir,
        profile=profile,
        cycle_id="s4_unit",
        run_id="run_s4_0",
        execute=True,
        domain_id=150,
        seed=7,
        max_inputs=54,
        carrier=carrier,
    )
    assert rep["budget"]["depth1_executed"] == 50
    assert rep["budget"]["depth2_executed"] == 4
    assert rep["taxonomy_coverage"]["capability_coverage_pct"] == 93.75
    assert rep["formal_root_cause_count"] == 1
    assert rep["differential_count"] == 1

    anomaly_entry = next(r for r in rep["results"] if r["verdict"]["verdict"] == "anomaly")
    replay_dir = tmp_path / "replay"
    r_rep = replay_s4_capsule(
        Path(anomaly_entry["capsule_path"]),
        output_dir=replay_dir,
        domain_id=199,
        carrier=carrier,
    )
    assert r_rep["status"] == "pass"
    assert r_rep["fresh_domain"] is True
    audit = audit_s4_replay(Path(r_rep["report_path"]))
    assert audit["valid"] is True


def test_s4_and_5mod_unified_cli_planning(tmp_path):
    s4_out = tmp_path / "s4_plan"
    r1 = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/run_fuzz_campaign.py"),
            "--exploratory-profile",
            str(REPO_ROOT / "config/s4_fuzz/profiles/s4-xtypes-schema-long.json"),
            "--cycle-id",
            "s4_plan_test",
            "--output-root",
            str(s4_out),
            "--allow-dirty-source",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    j1 = json.loads(r1.stdout)
    assert j1["stop_reason"] == "execute_false_planned_only"
    assert j1["taxonomy_coverage"]["capability_coverage_pct"] == 93.75

    u5_out = tmp_path / "u5_plan"
    r2 = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts/run_fuzz_campaign.py"),
            "--exploratory-profile",
            str(REPO_ROOT / "config/unified_fuzz/profiles/r2f-unified-5mod-suite.json"),
            "--cycle-id",
            "u5_plan_test",
            "--output-root",
            str(u5_out),
            "--allow-dirty-source",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    j2 = json.loads(r2.stdout)
    assert j2["stop_reason"] == "execute_false_planned_only"
    assert j2["global_taxonomy_rollup"]["active_5module_summary"]["historical_bug_denominator"] == 147
