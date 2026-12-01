"""Prepared F1 duplicates must remain non-executed, auditable search results."""
from copy import deepcopy
import json
import shutil
from unittest.mock import Mock, patch

import pytest

from r2f.campaign import runner
from r2f.campaign.checkpoint import load_checkpoint, make_checkpoint_hook
from r2f.core.evidence import canonical_hash, raw_sha256
from r2f.reports import exploratory_builder as builder
from r2f.reports import run_report as reports
from test_exploratory_checkpoint import SOURCE
from test_model_search_frontier import CYCLE, fresh, profile


def _run_duplicate(tmp_path, *, samples=2):
    doc = profile()
    doc["search"].update(max_depth=1, samples_per_class=samples)
    doc["sampling_kinds"] = ["representative"]
    doc["surfaces"] = ["P01"]
    specs = [doc["seed_specs"], doc["declared_seed_specs_union"]]
    for cycle in doc["cycles"]:
        cycle["surfaces"] = ["P01"]
        specs.append(cycle["seed_specs"])
    for group in specs:
        for spec in group:
            spec["mutation_routes"] = spec["mutation_routes"][:1]
    first, second = tmp_path / "first", tmp_path / "second"
    runtime = Mock(side_effect=AssertionError("prepared duplicate must not execute"))
    with patch.object(runner, "source_manifest", return_value=deepcopy(SOURCE)), \
            patch.object(runner, "runtime_for_boundary", return_value=runtime):
        state = fresh(doc)
        hook = make_checkpoint_hook(first, profile=doc, cycle_id=CYCLE,
                                    source_manifest=SOURCE)
        runner.run_exploratory_cycle(
            first, **state, profile=doc, max_inputs=1, checkpoint_hook=hook,
            execute=False, runtime=runtime, run_id="f1-first",
            runtime_boundary="isolated_netns")
        state = load_checkpoint(first, profile=doc, cycle_id=CYCLE,
                                source_manifest=SOURCE, output_dir=second)
        hook = make_checkpoint_hook(second, profile=doc, cycle_id=CYCLE,
                                    source_manifest=SOURCE,
                                    continuation=state["continuation"])
        result = runner.run_exploratory_cycle(
            second, **state, profile=doc, max_inputs=samples, checkpoint_hook=hook,
            execute=True, runtime=runtime, run_id="f1-duplicate",
            runtime_boundary="isolated_netns")
    runtime.assert_not_called()
    report = json.loads((second / "report.json").read_text())
    assert report["rows"]
    assert all(row["reason_code"] == "model_duplicate_content" for row in report["rows"])
    return second, result, report


@pytest.fixture
def duplicate(tmp_path):
    return _run_duplicate(tmp_path)


def test_unsubmitted_f1_duplicate_does_not_abort_campaign(duplicate):
    _, result, report = duplicate
    row = report["rows"][0]
    assert row["actual_run"] is False
    assert result["abort"] is None, result["abort"]


def test_unsubmitted_f1_duplicate_report_is_auditable_without_execution_credit(duplicate):
    root, _, _ = duplicate
    audit = reports.audit_exploratory_report(root / "report.json")
    assert audit["evidence_valid"], audit["errors"]
    assert audit["coverage_entries"] == 0
    assert not audit["all_oracles_pass"]
    assert not audit["sealed"]


def test_duplicate_remains_a_generation_result_without_runtime_credit(duplicate):
    root, result, report = duplicate
    row = report["rows"][0]
    assert result["budget"]["actual"] == result["budget"]["attempted"] == 0
    assert result["budget"]["executed"] == result["budget"]["unique_actual"] == 0
    assert result["feedback"]["events"] == []
    assert all(row[k] is False for k in ("candidate_eligible", "feedback_eligible", "seal_eligible"))
    assert not any(row["mutation_receipt"].values())
    qualification = reports.boundary_qualification_for_row(root, row, report)
    assert qualification["status"] == "not_applicable"
    assert qualification["eligible"] is False
    proof = report["artifact_qualifications"][row["cell_id"]]["qualification"]
    assert proof["real_runtime_attempt"] is proof["real_ros_execution"] is False
    ledger = json.loads((root / report["candidate_ledger_path"]).read_text())
    assert ledger["natural_candidate_count"] == 0
    assert ledger["root_cause_accounting"]["independent_new_root_causes"] == 0


def _save_consistent_row(root, row, report):
    """Rehash the envelopes so negative cases exercise the artifact proof."""
    producer = deepcopy(row)
    producer["binding"] = producer.pop("generation_binding")
    case = root / "cases" / row["cell_id"]
    (case / "row.json").write_text(json.dumps(producer))
    path = root / "cycle-input.json"
    cycle = json.loads(path.read_text())
    cycle["rows"] = [producer]
    path.write_text(json.dumps(cycle))
    report["proof_provenance"]["cycle_sha256"] = canonical_hash(cycle)
    report["proof_provenance"]["cycle_file_sha256"] = raw_sha256(path)


@pytest.mark.parametrize("damage", [
    "raw", "runtime_dir", "submission", "effect", "candidate", "feedback", "seal",
    "workspace", "facts", "oracle", "task", "content", "parent", "model_outcome",
    "model_journal", "runtime_path",
])
def test_duplicate_exemption_rejects_forgery_after_envelope_rehash(duplicate, damage):
    root, _, report = duplicate
    row = report["rows"][0]
    case = root / "cases" / row["cell_id"]
    if damage == "raw":
        row["raw_path"] = "forged.jsonl"
    elif damage == "runtime_path":
        row["runtime_result_path"] = str(root / "foreign" / "runtime_result.json")
    elif damage == "runtime_dir":
        (case / "runtime").mkdir()
    elif damage == "submission":
        (case / "submission_intent.json").write_text("{}")
    elif damage == "effect":
        row["mutation_receipt"]["effect_observed"] = True
    elif damage in {"candidate", "feedback", "seal"}:
        row[damage + "_eligible"] = True
    elif damage == "workspace":
        row["workspace_executed"] = True
    elif damage == "facts":
        row["typed_facts"] = {}
    elif damage == "oracle":
        row["oracle"] = {}
    elif damage == "task":
        row["input_search"]["task_id"] = "e" * 64
    elif damage == "content":
        row["content_sha256"] = "e" * 64
    elif damage == "parent":
        row["parent_content_sha256"] = "e" * 64
    else:
        path = root / "selection_log.json"
        saved = json.loads(path.read_text())
        if damage == "model_outcome":
            task = next(t for t in saved["frontier"]["tasks"]
                        if t["task_id"] == row["input_search"]["task_id"])
            task["generation_outcome"] = "generated"
        else:
            saved["frontier"]["journal"][-1]["actual"] = True
        path.write_text(json.dumps(saved))
    _save_consistent_row(root, row, report)
    with pytest.raises(ValueError):
        builder.qualify_f1_artifacts(root, row, report)
    errors = []
    assert not reports._verify_exploratory_row(root, row, report, errors)
    assert errors


def test_ordinary_isolated_plan_cannot_use_duplicate_boundary_labels(duplicate):
    root, _, _ = duplicate
    first = root.parent / "first"
    report = json.loads((first / "report.json").read_text())
    row = report["rows"][0]
    assert row.get("reason_code") != "model_duplicate_content"
    row["boundary_qualification"] = {
        "status": "not_applicable", "eligible": False,
        "reason_code": "model_duplicate_content_no_execution", "errors": [],
    }
    qualification = reports.boundary_qualification_for_row(first, row, report)
    assert qualification["status"] == "unknown"
    assert qualification["reason_code"] == "isolated_boundary_qualification_pending"


def test_campaign_continues_across_multiple_unsubmitted_duplicates(tmp_path):
    root, result, report = _run_duplicate(tmp_path, samples=3)
    assert len(report["rows"]) == 2
    assert result["abort"] is None
    assert result["budget"]["selected"] == 3
    assert result["budget"]["actual"] == 0
    audit = reports.audit_exploratory_report(root / "report.json")
    assert audit["evidence_valid"], audit["errors"]


def test_duplicate_proof_rejects_negative_selection_sequence(tmp_path):
    root, _, report = _run_duplicate(tmp_path)
    row = report["rows"][0]
    old_case = root / "cases" / row["cell_id"]
    row["cell_id"] = report["run_id"] + ".-001.P01"
    case = root / "cases" / row["cell_id"]
    shutil.copytree(old_case, case)
    row["runtime_result_path"] = str(case / "runtime" / "runtime_result.json")
    row["runtime_config_path"] = str(case / "runtime_config.json")
    row["replay_path"] = str(case / "capsule.json")
    config_path = case / "runtime_config.json"
    config = json.loads(config_path.read_text())
    config["cell_id"] = row["cell_id"]
    config_path.write_text(json.dumps(config))
    _save_consistent_row(root, row, report)
    with pytest.raises(ValueError, match="f1_duplicate_selection_missing"):
        builder.qualify_f1_artifacts(root, row, report)
