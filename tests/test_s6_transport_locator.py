"""Fast offline unit tests for S6_TRANSPORT_LOCATOR_REACHABILITY and S1+S3+S4+S5+S6+S8 6-module unified suite (< 5s)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

import pytest

from r2f.core.registry import Registry
from r2f.core.taxonomy import (
    ACTIVE_IMPLEMENTED_MODULES,
    ACTIVE_SIX_MODULES,
    ALL_DDS_THREE_L2_BUG_COUNTS,
    compute_global_taxonomy_rollup,
    compute_taxonomy_coverage,
    list_capabilities,
)
from r2f.modules.s1.module import register as register_s1
from r2f.modules.s3.module import register as register_s3
from r2f.modules.s4.module import register as register_s4
from r2f.modules.s5.module import register as register_s5
from r2f.modules.s6.facts import S6FactProducer
from r2f.modules.s6.module import register as register_s6
from r2f.modules.s6.mutators import S6_OPERATORS, generate_s6_evolved_case
from r2f.modules.s6.oracles import (
    RULE_TRANSPORT_CRASH,
    RULE_TRANSPORT_FALLBACK_MIGRATION,
    RULE_TRANSPORT_ISOLATION_DEDUP,
    RULE_TRANSPORT_RECONNECT_WEDGE,
    RULE_TRANSPORT_REFLECTION_STORM,
    RULE_TRANSPORT_RESOURCE_LEAK,
    S6Oracle,
    evaluate_s6_cross_rmw_differential,
)
from r2f.modules.s6.runner import (
    audit_s6_replay,
    build_s6_plan,
    replay_s6_capsule,
    run_s6_cycle,
)
from r2f.modules.s8.module import register as register_s8
from r2f.runtime.transport_locator_carrier import (
    LOCATOR_KIND_SHM_FASTDDS,
    LOCATOR_KIND_UDPV4,
    LOCATOR_KIND_UDPV6,
    SUBMSG_INFO_REPLY,
    SUBMSG_INFO_REPLY_IP4,
    SUBMSG_INFO_SRC,
    build_info_reply_ip4_submsg,
    build_info_reply_submsg,
    build_info_src_submsg,
    encode_datasharing_pid,
    encode_rtps_locator,
)

pytestmark = pytest.mark.s6
REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeS6Carrier:
    carrier_id = "transport_locator_loopback"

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
            t_mode = (prepared.get("mutation_spec") or {}).get("transport_mode", "standard_wire_and_shm")
            raw = {
                "rmw": execution["rmw"],
                "domain_id": execution["domain_id"],
                "transport_mode": t_mode,
                "target_ready": True,
                "seed_ready": True,
                "stimulus_applied": True,
                "templates_captured": True,
                "wire_packet_count": 3,
                "wire_receipts": [{"kind": "SPDP_LOCATOR", "dst_port": 7400, "len": 120, "sha256": "cd" * 32}],
                "peer_errors": [],
                "target_rc": 0,
                "target_signal": None,
                "target_timed_out": False,
                "target_summary": {
                    "base_rx": ["SEED_0", "HEALTH_0", "HEALTH_1"],
                    "rel_rx": ["MH_DUP_SN1"],
                    "be_rx": ["MH_DUP_SN1"],
                    "cft_rx": ["ALLOW_SHM_0", "ALLOW_UDP_0"],
                    "out_published": 20,
                    "cft_native_active": True,
                    "unhandled_errors": [],
                    "graph_snapshot": {"topic_count": 6, "rel_pubs": 0, "base_pubs": 1, "graph_errors": []},
                },
                "transport_observations": {
                    "fallback_probe_port_a_rtps": 12,
                    "shm_fallback_port_a_rtps": 11,
                    "pre_mig_port_a_rtps": 8,
                    "post_mig_port_b_rtps": 10,
                    "udp_out_datagrams_window_delta": 8,
                    "ds_kill_and_restart": True,
                    "ds_pre_rx": 6,
                    "ds_post_rx": 6,
                    "spdp_multicast_leaked_under_ds": 0,
                    "veth_link_flapped": True,
                    "pre_flap_rx": 5,
                    "post_flap_rx": 6,
                    "localhost_range_active": True,
                    "remote_netns_lan_discovered_pubs": 0,
                    "remote_netns_lan_injected_rx": [],
                },
                "shm_snapshot": {"pre": [], "peak": ["fastrtps_port7000"], "post": ["fastrtps_port7000"]},
                "proc_pre": {"VmRSS": 48000, "VmSize": 280000, "fd_count": 90},
                "proc_peak": {"VmRSS": 49000, "VmSize": 282000, "fd_count": 92},
            }
        raw_path = out_dir / "s6_transport_raw.json"
        raw_bytes = (json.dumps(raw, sort_keys=True) + "\n").encode("utf-8")
        raw_path.write_bytes(raw_bytes)
        return {
            "carrier_id": self.carrier_id,
            "raw_path": str(raw_path),
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "raw": raw,
        }


def test_s6_registry_coexistence_8824_taxonomy_and_6mod_170_rollup():
    reg = Registry()
    register_s1(reg)
    register_s3(reg)
    register_s4(reg)
    register_s5(reg)
    s6_mod = register_s6(reg)
    register_s8(reg)
    assert s6_mod.id == "s6"
    assert set(ACTIVE_SIX_MODULES) == {"s1", "s3", "s4", "s5", "s6", "s8"}
    assert "s6" in ACTIVE_IMPLEMENTED_MODULES
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS[m] for m in ACTIVE_SIX_MODULES) == 170
    assert sum(ALL_DDS_THREE_L2_BUG_COUNTS.values()) == 196

    all_s6_caps = list_capabilities("s6")
    assert len(all_s6_caps) == 17
    assert all_s6_caps["S6.B4.offline_optional_transport_rpath_build"].blackbox_public is False
    assert all_s6_caps["S6.B5.external_dds_router_tls_product"].blackbox_public is False

    op_caps = {c for op in S6_OPERATORS.values() for c in op.capabilities}
    assert len(op_caps) == 15
    assert "S6.B4.offline_optional_transport_rpath_build" not in op_caps
    assert "S6.B5.external_dds_router_tls_product" not in op_caps

    cov = compute_taxonomy_coverage("s6", op_caps)
    assert cov["covered_capabilities"] == 15
    assert cov["total_capabilities"] == 17
    assert cov["capability_coverage_pct"] == 88.24
    assert cov["weighted_coverage_pct"] == 88.41
    assert cov["meets_80_pct_goal"] is True
    assert cov["meets_85_pct_goal"] is True

    mod_reports = {
        m: compute_taxonomy_coverage(
            m,
            {cid for cid, cap in list_capabilities(m).items() if cap.blackbox_public},
        )
        for m in ACTIVE_SIX_MODULES
    }
    rollup = compute_global_taxonomy_rollup(mod_reports)
    s6_sum = rollup["active_6module_summary"]
    assert s6_sum["historical_bug_denominator"] == 170
    assert s6_sum["covered_capabilities"] == 105
    assert s6_sum["total_capabilities"] == 108
    assert s6_sum["all_modules_at_least_80_pct"] is True
    assert rollup["full_dds_three_8module_summary"]["total_historical_bug_denominator"] == 196
    assert rollup["full_dds_three_8module_summary"]["implemented_module_bug_denominator"] == 170
    assert rollup["full_dds_three_8module_summary"]["implemented_share_of_total_pct"] == 86.73
    assert rollup["full_dds_three_8module_summary"]["global_weighted_coverage_of_196_pct"] >= 83.0


def test_s6_locator_datasharing_and_info_reply_wire_encoders():
    loc_v4 = encode_rtps_locator(LOCATOR_KIND_UDPV4, 7410, ipv4="127.0.0.1")
    assert len(loc_v4) == 24
    k4, p4 = struct.unpack("<iI", loc_v4[:8])
    assert k4 == 1 and p4 == 7410
    assert loc_v4[20:24] == b"\x7f\x00\x00\x01"

    loc_v6 = encode_rtps_locator(LOCATOR_KIND_UDPV6, 7411, ipv6="::1")
    assert len(loc_v6) == 24
    assert loc_v6[-1] == 1

    loc_shm = encode_rtps_locator(LOCATOR_KIND_SHM_FASTDDS, 18911, raw_addr=b"\x55\xc1\xa5\x00")
    k_shm, p_shm = struct.unpack("<iI", loc_shm[:8])
    assert k_shm == 16 and p_shm == 18911

    ds_pid = encode_datasharing_pid(kind=1, shm_dir="/dev/shm", domain_ids=(0x1122334455667788,))
    assert len(ds_pid) % 4 == 0

    sm_src = build_info_src_submsg(b"\x01" * 12)
    assert sm_src[0] == SUBMSG_INFO_SRC and len(sm_src) == 24
    sm_rep4 = build_info_reply_ip4_submsg("127.0.0.1", 7412, multicast_ipv4="239.255.0.1", multicast_port=7400)
    assert sm_rep4[0] == SUBMSG_INFO_REPLY_IP4 and len(sm_rep4) == 20
    sm_rep = build_info_reply_submsg([loc_v4], num_unicast_override=0x7FFFFFFF)
    assert sm_rep[0] == SUBMSG_INFO_REPLY


def test_s6_compositional_evolution_invariants():
    rng = random.Random(202608)
    rmws = ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"]
    for i in range(35):
        case = generate_s6_evolved_case(rng, case_index=i, rmws=rmws)
        assert case["depth"] in (2, 3)
        if case["transport_mode"] != "standard_wire_and_shm":
            assert case["wire_steps"] == []


def test_s6_precondition_gate_and_all_7_oracle_rules():
    fp = S6FactProducer()
    oracle = S6Oracle()

    # Unmet precondition -> strictly inconclusive, 0 SUT candidate credit
    unmet = fp.produce({"raw": {"target_ready": False, "seed_ready": False, "stimulus_applied": False}})
    v_unmet = oracle.evaluate(None, unmet)
    assert v_unmet["verdict"] == "inconclusive"
    assert v_unmet["candidate_eligible"] is False

    base_raw = {
        "rmw": "rmw_fastrtps_cpp",
        "transport_mode": "standard_wire_and_shm",
        "target_ready": True,
        "seed_ready": True,
        "stimulus_applied": True,
        "wire_packet_count": 3,
        "peer_errors": [],
        "target_rc": 0,
        "target_signal": None,
        "target_timed_out": False,
        "oracle_expectations": {},
        "target_summary": {
            "base_rx": ["SEED_0", "HEALTH_0"],
            "rel_rx": [],
            "be_rx": [],
            "cft_rx": [],
            "unhandled_errors": [],
            "graph_snapshot": {"graph_errors": []},
        },
        "transport_observations": {},
        "proc_pre": {"VmRSS": 50000, "VmSize": 300000, "fd_count": 100},
        "proc_peak": {"VmRSS": 51000, "VmSize": 301000, "fd_count": 101},
    }

    # 1. Crash
    assert oracle.evaluate(None, fp.produce({"raw": {**base_raw, "target_rc": -11, "target_signal": "SIGSEGV"}}))["rule_id"] == RULE_TRANSPORT_CRASH

    # 2. Reconnection failure / Discovery Server restart wedge
    r_ds_wedge = {
        **base_raw,
        "transport_mode": "discovery_server_reconnect",
        "transport_observations": {"ds_kill_and_restart": True, "ds_pre_rx": 6, "ds_post_rx": 0, "spdp_multicast_leaked_under_ds": 0},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_ds_wedge}))["rule_id"] == RULE_TRANSPORT_RECONNECT_WEDGE

    # 3. Self-reflection packet storm
    r_storm = {
        **base_raw,
        "oracle_expectations": {"check_reflection_storm": True},
        "transport_observations": {"udp_out_datagrams_window_delta": 950},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_storm}))["rule_id"] == RULE_TRANSPORT_REFLECTION_STORM

    # 4. Multi-locator SHM/blackhole fallback broken
    r_fb = {
        **base_raw,
        "oracle_expectations": {"expect_shm_to_udp_fallback": True},
        "transport_observations": {"shm_fallback_port_a_rtps": 0},
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_fb}))["rule_id"] == RULE_TRANSPORT_FALLBACK_MIGRATION

    # 5. Two-netns LOCALHOST range isolation breach
    r_iso = {
        **base_raw,
        "transport_mode": "localhost_range_isolation",
        "oracle_expectations": {"expect_localhost_range_isolated": True},
        "transport_observations": {
            "localhost_range_active": True,
            "remote_netns_lan_discovered_pubs": 1,
            "remote_netns_lan_injected_rx": ["REMOTE_NETNS_LAN_INJECT_1"],
        },
    }
    assert oracle.evaluate(None, fp.produce({"raw": r_iso}))["rule_id"] == RULE_TRANSPORT_ISOLATION_DEDUP

    # 6. Resource leak
    r_mem = {**base_raw, "proc_peak": {"VmRSS": 130000, "VmSize": 301000, "fd_count": 101}}
    assert oracle.evaluate(None, fp.produce({"raw": r_mem}))["rule_id"] == RULE_TRANSPORT_RESOURCE_LEAK


def test_s6_cycle_ledger_dedup_and_fresh_domain_replay_audit(tmp_path: Path):
    def custom_handler(scenario, prepared, execution):
        is_fast = execution["rmw"] == "rmw_fastrtps_cpp"
        return {
            "rmw": execution["rmw"],
            "domain_id": execution["domain_id"],
            "transport_mode": "standard_wire_and_shm",
            "target_ready": True,
            "seed_ready": True,
            "stimulus_applied": True,
            "templates_captured": True,
            "wire_packet_count": 2,
            "peer_errors": [],
            "target_rc": 0,
            "target_signal": None,
            "target_timed_out": False,
            "target_summary": {
                "base_rx": ["SEED_0", "HEALTH_0"],
                "rel_rx": [],
                "be_rx": [],
                "cft_rx": [],
                "unhandled_errors": [],
                "graph_snapshot": {"graph_errors": []},
            },
            "transport_observations": {
                "shm_fallback_port_a_rtps": 0 if is_fast else 14,
            },
            "proc_pre": {"VmRSS": 40000, "VmSize": 250000, "fd_count": 80},
            "proc_peak": {"VmRSS": 41000, "VmSize": 251000, "fd_count": 81},
        }

    carrier = _FakeS6Carrier(handler=custom_handler)
    profile = {
        "schema_version": "r2f.s6-fuzz-profile/v1",
        "profile_id": "s6-unit-test",
        "continuous_evolution": False,
        "artifact_diet": True,
        "rmws": ["rmw_fastrtps_cpp", "rmw_cyclonedds_cpp"],
        "operators": ["b2_wire_shm16_nonexistent_port_udp_fallback"],
        "budget": {"max_inputs": 2},
    }
    plan = build_s6_plan(profile)
    assert len(plan) == 2

    cycle_dir = tmp_path / "cycle-0000"
    res = run_s6_cycle(
        cycle_dir,
        profile=profile,
        cycle_id="s6_ut",
        run_id="fuzz-ut.0000",
        execute=True,
        domain_id=135,
        carrier=carrier,
    )
    assert res["budget"]["executed"] == 2
    assert res["formal_root_cause_count"] == 1
    assert res["differential_count"] == 1

    diffs = evaluate_s6_cross_rmw_differential(res["results"])
    assert len(diffs) == 1

    fast_entry = next(r for r in res["results"] if r["rmw"] == "rmw_fastrtps_cpp")
    replay_dir = tmp_path / "replay-fast"
    rep = replay_s6_capsule(
        Path(fast_entry["capsule_path"]),
        output_dir=replay_dir,
        domain_id=198,
        carrier=carrier,
    )
    assert rep["status"] == "pass"
    assert rep["fresh_domain"] is True
    audit = audit_s6_replay(Path(rep["report_path"]))
    assert audit["valid"] is True


def test_s6_and_6mod_cli_planning_smoke(tmp_path: Path):
    out_s6 = tmp_path / "plan_s6"
    rc1 = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "run_fuzz_campaign.py"),
            "--exploratory-profile",
            str(REPO_ROOT / "config" / "s6_fuzz" / "profiles" / "s6-transport-locator-long.json"),
            "--cycle-id",
            "s6_plan_test",
            "--output-root",
            str(out_s6),
            "--allow-dirty-source",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    j1 = json.loads(rc1.stdout)
    assert j1["stop_reason"] == "execute_false_planned_only"
    assert j1["total_selected"] == 48
    assert j1["taxonomy_coverage"]["capability_coverage_pct"] == 88.24
    assert j1["taxonomy_coverage"]["weighted_coverage_pct"] == 88.41

    out_6m = tmp_path / "plan_7mod"
    rc2 = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "run_fuzz_campaign.py"),
            "--exploratory-profile",
            str(REPO_ROOT / "config" / "unified_fuzz" / "profiles" / "r2f-unified-7mod-suite.json"),
            "--cycle-id",
            "suite7_plan_test",
            "--output-root",
            str(out_6m),
            "--allow-dirty-source",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    j2 = json.loads(rc2.stdout)
    assert j2["stop_reason"] == "execute_false_planned_only"
    s6_rollup = j2["global_taxonomy_rollup"]["active_6module_summary"]
    assert s6_rollup["historical_bug_denominator"] == 170
    assert set(s6_rollup["module_ids"]) == {"s1", "s3", "s4", "s5", "s6", "s8"}
    assert j2["global_taxonomy_rollup"]["active_modules"]["s6"]["capability_coverage_pct"] == 88.24
    assert j2["global_taxonomy_rollup"]["active_modules"]["s6"]["weighted_coverage_pct"] == 88.41
    assert j2["global_taxonomy_rollup"]["full_dds_three_8module_summary"]["implemented_module_bug_denominator"] == 189
