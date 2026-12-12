"""Reject contradictory all-match inputs, not negative QoS exploration itself."""
from copy import deepcopy

import pytest

from r2f.campaign.topology_search import (
    CHAINS_SCHEMA, ChainGenerationRejected, descriptor, enumerate_tasks, generate,
)
from r2f.core.evidence import canonical_hash
from r2f.modules.s1 import topology_model as model


def request(program):
    layer = {"operator_id": "action.insert", "slot_id": "S1.topology.actions",
             "class_id": "handler_rng", "context": {}}
    desc = descriptor({"schema": CHAINS_SCHEMA, "chain_length": 2,
                       "samples": [{"class_id": "barrier", "layers": [layer, deepcopy(layer)]}]},
                      ["action.insert"])
    parent = {"final_config": {"topology_program": program},
              "content_sha256": canonical_hash(program)}
    task = enumerate_tasks(parent, desc)[0][0]
    task.update(parent_content_sha256=parent["content_sha256"], rng_seed=17)
    return parent, task, desc


def program(readers=1):
    p = model.generate_program(5, writers=1, readers=readers)
    for ep in p["endpoints"]:
        ep["topic"] = "/r2f/barrier"
        ep["qos"]["reliability"] = "reliable"
    return p


def barrier(p, targets=None):
    params = {"condition": "matched", "timeout_sec": 1.0}
    if targets is not None:
        params["endpoint_ids"] = targets
    p["actions"].append({"action_id": "must_match", "op": "barrier",
                         "endpoint_id": None, "generation": None,
                         "params": params, "depends_on": []})


@pytest.mark.parametrize("targets", [None, ["w0", "r0"]])
def test_known_incompatible_match_barrier_is_generation_rejection(targets):
    p = program()
    p["endpoints"][1]["qos"]["deadline_sec"] = 0.001
    barrier(p, targets)
    with pytest.raises(ChainGenerationRejected, match="matched_barrier_known_incompatible") as caught:
        generate(*request(p))
    accounting = caught.value.accounting
    assert accounting["full_sequence_rejected"] is True
    assert accounting["effective_layers"] == 0
    assert accounting["execution_evidence"] is False
    assert accounting["candidate_eligible"] is False
    assert "matched_barrier_known_incompatible" in accounting["failure"]["reason"]


def test_negative_qos_without_match_barrier_remains_explorable():
    p = program()
    p["endpoints"][1]["qos"]["deadline_sec"] = 0.001
    plan = generate(*request(p))
    assert model.predict_graph(plan.final_config["topology_program"])["forbidden"]


def test_match_barrier_only_checks_its_declared_scope():
    p = program(readers=2)
    p["endpoints"][2]["qos"]["deadline_sec"] = 0.001
    barrier(p, ["w0", "r0"])
    assert generate(*request(p)).final_config


def test_unknown_compatibility_is_not_rejected_or_promoted_to_match():
    p = program()
    p["endpoints"][1]["qos"]["deadline_sec"] = None
    barrier(p)
    graph = model.predict_graph(generate(*request(p)).final_config["topology_program"])
    assert graph["unknown"] and not graph["allowed"]
    assert graph["execution_evidence"] is False


def test_match_barrier_without_any_pair_is_rejected():
    p = program(readers=0)
    barrier(p)
    with pytest.raises(ChainGenerationRejected, match="matched_barrier_no_live_pair"):
        generate(*request(p))
