"""Targeted unit tests for Issue 1: S1 CFT boundary lengths, SQL passthrough,
signal crash preservation, and 1W2R replay gate.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.s1_fast

from r2f.campaign.corpus import corpus_from_profile
from r2f.campaign.identity import source_identity_admitted
from r2f.campaign.topology_adapter import _detect_sut_signal_crashes, _is_signal_returncode
from r2f.campaign.topology_cft_observation import string_filter_expectation
from r2f.modules.s1 import fuzz_mutators_v2 as v2
from r2f.modules.s1.topology_cft_matrix import (
    CFT_BOUNDARY_SEED,
    STRING_BOUNDARY_LENGTHS,
    cft_boundary_program,
)
from r2f.modules.s1.topology_input import TOPOLOGY_FACT_PRODUCER, TOPOLOGY_TARGET
from r2f.modules.s1.topology_model import validate_program
from r2f.modules.s1.topology_oracles import FACTS_SCHEMA, evaluate_topology
from r2f.runtime.filter_backend import ContentFilterAdapter, content_filter_options, validate_filter


def test_boundary_length_constants_and_seed_valid():
    assert STRING_BOUNDARY_LENGTHS == (0, 1, 254, 255, 256, 512)
    assert v2.STRING_BOUNDARY_LENGTHS == STRING_BOUNDARY_LENGTHS
    program = cft_boundary_program()
    assert validate_program(program)["status"] == "valid"
    payloads = [
        a["params"]["payload"]
        for a in program["actions"]
        if a["op"] == "publish_batch" and "payload" in a["params"]
    ]
    assert any(len(p) >= 256 for p in payloads)
    assert any(len(p) > 400 for p in payloads)


def test_filter_expr_boundary_suffix_and_contains_mutations():
    seed = cft_boundary_program()
    suffix_case = v2.mutate(
        "S1.topology", "filter.expr", seed, seed=0,
        slot_id="S1.topology.filter",
        context={"filter_variant": "boundary_suffix", "endpoint_index": 1},
    )
    r0 = next(ep for ep in suffix_case.input["endpoints"] if ep["logical_id"] == "r0")
    assert r0["filter"]["expression"] == "data LIKE %0"
    assert r0["filter"]["parameters"] == ["'%AA'"]
    assert validate_program(suffix_case.input)["status"] == "valid"

    contains_case = v2.mutate(
        "S1.topology", "filter.expr", seed, seed=1,
        slot_id="S1.topology.filter",
        context={"filter_variant": "boundary_contains", "endpoint_index": 1},
    )
    r0_c = next(ep for ep in contains_case.input["endpoints"] if ep["logical_id"] == "r0")
    assert r0_c["filter"]["parameters"] == ["'%L04SENTINEL9B3D%'"]


def test_string_filter_expectation_catches_suffix_mismatch():
    full_json = json.dumps({"declared_payload": "A" * 256, "writer_id": "w0"}, sort_keys=True)
    assert len(full_json) > 256
    # Truncated to 255 bytes it ends with AA, but full JSON ends with "}".
    assert full_json[:255].endswith("AA")
    assert string_filter_expectation("data LIKE %0", ["'%AA'"], full_json) is False


def test_filter_passthrough_invalid_mode_default_vs_enabled():
    rejected = validate_filter("data ==", [], field_types={"data": "string"})
    assert rejected["ok"] is False

    passed = validate_filter(
        "data ==", [], field_types={"data": "string"}, passthrough_invalid=True
    )
    assert passed["ok"] is True
    assert passed["passthrough_invalid"] is True
    assert passed["parser_warning"]["ok"] is False
    assert passed["expression"] == "data =="


def test_content_filter_adapter_update_passthrough_calls_setter():
    calls = []

    class FakeSubscription:
        def set_content_filter(self, expr, params):
            calls.append((expr, list(params)))
            raise RuntimeError("RMW rejected syntax error")

    adapter = ContentFilterAdapter()
    adapter.attach(FakeSubscription())

    # Default mode blocks syntax-invalid expression before calling setter
    r_default = adapter.update("data ==", [], field_types={"data": "string"})
    assert r_default["ok"] is False
    assert calls == []

    # Passthrough mode forwards to setter and records failure
    events = []
    r_pass = adapter.update(
        "data ==", [], field_types={"data": "string"},
        passthrough_invalid=True,
        api_event=lambda stage, **kw: events.append((stage, kw)),
    )
    assert calls == [("data ==", [])]
    assert r_pass["api_status"] == "failed"
    assert r_pass["passthrough_invalid"] is True
    assert [stage for stage, _ in events] == ["set_begin", "set_failure"]


def test_content_filter_options_passthrough():
    built = []
    opt = content_filter_options(
        "data ==", [],
        options_factory=lambda expr, params: built.append((expr, params)) or (expr, params),
        passthrough_invalid=True,
    )
    assert opt == ("data ==", [])
    assert built == [("data ==", [])]


def test_state_transition_invalid_mutation_appends_dynamic_update():
    seed = cft_boundary_program()
    case = v2.mutate(
        "S1.topology", "filter.expr", seed, seed=2,
        slot_id="S1.topology.filter",
        context={"filter_variant": "state_transition_invalid"},
    )
    assert validate_program(case.input)["status"] == "valid"
    updates = [a for a in case.input["actions"] if a["op"] == "update_filter"]
    assert len(updates) == 1
    assert updates[0]["params"]["expression"] == "data = 123"
    assert updates[0]["params"]["passthrough_invalid"] is True


def test_detect_sut_signal_crashes_after_public_api():
    assert _is_signal_returncode(-11) is True
    assert _is_signal_returncode(139) is True
    assert _is_signal_returncode(0) is False
    assert _is_signal_returncode(1) is False

    token = {
        "event": "endpoint_created", "event_index": 2, "logical_id": "r0",
        "generation": 1, "endpoint_gid": "gid-r0", "pid": 4242, "real_ros": True,
        "fixture": False,
    }
    api_call = {
        "event": "content_filter_api_call", "event_index": 5, "logical_id": "r0",
        "generation": 1, "api_stage": "set_failure",
    }
    crash_marker = {
        "event": "worker_signal_crash", "event_index": 6, "logical_id": "r0",
        "generation": 1, "returncode": -11, "signal": 11, "action_id": "cft_invalid_transition",
    }
    exit_ev = {
        "event": "topology_worker_exit", "event_index": 7, "logical_id": "r0",
        "generation": 1, "pid": 4242, "returncode": -11,
    }
    events = [token, api_call, crash_marker, exit_ev]
    crashes = _detect_sut_signal_crashes(
        events, {("r0", 1): token}, lambda e: {"event_index": e["event_index"]}
    )
    assert len(crashes) == 1
    assert crashes[0]["signal"] == 11
    assert crashes[0]["returncode"] == -11
    assert crashes[0]["last_api_event"] == "content_filter_api_call"
    assert crashes[0]["action_id"] == "cft_invalid_transition"


def test_oracle_prioritizes_sut_signal_crash_over_tool_error():
    scenario = SimpleNamespace(target_id=TOPOLOGY_TARGET, arm="mutated")
    facts = {
        "schema": FACTS_SCHEMA,
        "producer_id": TOPOLOGY_FACT_PRODUCER,
        "target_id": TOPOLOGY_TARGET,
        "fixture": False,
        "control_excluded": False,
        "tool_error": False,
        "diagnostic_valid": True,
        "execution_evidence": True,
        "environment_healthy": True,
        "process_healthy": True,
        "source_provenance_qualified": True,
        "preconditions_reached": True,
        "endpoint_identity_complete": True,
        "observation_complete": False,
        "candidate_eligible": True,
        "pairs": [],
        "endpoint_lineage": [{"logical_id": "r0", "generation": 1}],
        "fact_values": {},
        "sut_signal_crash": {
            "logical_id": "r0", "generation": 1, "returncode": -11, "signal": 11,
            "action_id": "cft_invalid_transition",
        },
    }
    res = evaluate_topology(scenario, facts)
    assert res["verdict"] == "fail"
    assert res["forbidden_residuals"] == ["topology.worker_signal_crash"]
    assert res["responsibility_layer"] == "sut_candidate"
    assert res["candidate_eligible"] is True


def test_source_identity_admitted_respects_exploratory_flag(monkeypatch):
    dirty_source = {
        "head": "a" * 40,
        "behavior_tree_sha256": "b" * 64,
        "source_frozen": False,
        "dirty_behavior_paths": ["src/r2f/runtime/filter_backend.py"],
    }
    monkeypatch.delenv("R2F_EXPLORATORY_ALLOW_DIRTY", raising=False)
    assert source_identity_admitted(dirty_source) is False
    monkeypatch.setenv("R2F_EXPLORATORY_ALLOW_DIRTY", "1")
    assert source_identity_admitted(dirty_source) is True


def test_blackbox_explore_profile_loads_corpus_cleanly():
    profile_path = Path(__file__).resolve().parents[1] / "config/s1_fuzz/profiles/s1-cft-blackbox-explore.json"
    corpus = corpus_from_profile(profile_path, cycle_id="s1-closure-verify")
    seed_ids = [entry["seed_id"] for entry in corpus.entries.values()]
    assert seed_ids == [CFT_BOUNDARY_SEED]
