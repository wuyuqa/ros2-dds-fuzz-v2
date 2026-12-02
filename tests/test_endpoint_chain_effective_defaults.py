"""Default chain inputs change both layers; planning never proves DDS execution."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from r2f.campaign.corpus import corpus_from_profile
from r2f.campaign.feedback import FeedbackLog
from r2f.campaign.runner import run_exploratory_cycle
from r2f.campaign.scheduler import ExploratoryScheduler

ROOT = Path(__file__).resolve().parents[1]
SOURCE = {"source_repo": "/offline-fixture-only", "head": "fixture-head",
          "behavior_tree_sha256": "f" * 64, "source_frozen": True,
          "dirty_behavior_paths": []}


@pytest.mark.parametrize("cycle_id", ["late-endpoint-chain", "late-join-chain"])
@pytest.mark.parametrize("rmw", ["rmw_cyclonedds_cpp", "rmw_fastrtps_cpp"])
def test_default_chain_finite_parent_produces_two_changed_layers(tmp_path, cycle_id, rmw):
    profile = json.loads((ROOT / "config/s1_fuzz/profiles/endpoint-chains.json").read_text())
    profile["rmws"] = [rmw]
    cycle = next(c for c in profile["cycles"] if c["cycle_id"] == cycle_id)
    cycle["seed_specs"][0]["boundary_class"] = "finite"
    corpus = corpus_from_profile(profile, cycle_id=cycle_id)
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=2026120209, warmup=0)
    # Source identity is an external observation fixture, not runtime evidence.
    with patch("r2f.campaign.runner.source_manifest", return_value=deepcopy(SOURCE)):
        result = run_exploratory_cycle(tmp_path, corpus=corpus, feedback=feedback,
            scheduler=scheduler, profile=profile, execute=False, max_inputs=1,
            run_id="finite-default-chain", runtime_boundary="isolated_netns")
    assert result["rejected"] == []
    row = result["rows"][0]
    operations = row["mutation_plan"]["operations"]
    assert len(operations) == 2
    assert {op["surface_id"] for op in operations} == {"P01", "W02"}
    for operation in operations:
        assert operation["applicability_result"]["status"] == "applicable"
        assert operation["input_before_sha256"] != operation["input_after_sha256"]
    assert operations[0]["input_after_sha256"] == operations[1]["input_before_sha256"]
    saved = json.loads((Path(row["replay_path"]).parent / "mutation_plan.json").read_text())
    assert saved == row["mutation_plan"]
    assert row["actual_run"] is False
    assert row["execution_stage"] == "planned"
    assert not any(row["mutation_receipt"].values())
    assert feedback.events == []
