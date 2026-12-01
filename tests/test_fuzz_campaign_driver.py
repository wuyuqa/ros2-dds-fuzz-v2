"""Long-run driver contracts: bounded cycles, explicit stop, no rewritten evidence.

Every cycle here is offline (execute=False) or an injected fixture, so nothing
in this file is ROS/DDS execution evidence or a SUT candidate.
"""
import importlib.util
import json
from pathlib import Path

import pytest

from test_exploratory_checkpoint import CYCLE, REPO, SOURCE

def load_driver(monkeypatch):
    spec = importlib.util.spec_from_file_location("fuzz_campaign_driver",
                                                  REPO / "scripts/run_fuzz_campaign.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "source_manifest", lambda _repo: dict(SOURCE))
    monkeypatch.setattr("r2f.campaign.runner.source_manifest", lambda _repo: dict(SOURCE))
    return module

def write_profile(tmp_path, *, max_inputs=2, policy=None):
    from test_exploratory_checkpoint import profile
    doc = profile()
    doc["budget"] = {"max_inputs": max_inputs, "warmup_inputs": 0}
    if policy is not None:
        doc["candidate_policy"] = policy
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(doc))
    return path

def test_planning_only_runs_exactly_one_cycle_and_stops(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path)
    root = tmp_path / "out"
    assert driver.main(["--exploratory-profile", str(profile), "--cycle-id", CYCLE,
                        "--output-root", str(root), "--max-cycles", "5",
                        "--max-total-inputs", "50"]) == 0
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["stop_reason"] == "execute_false_planned_only"
    assert len(journal["cycles"]) == 1
    assert journal["execute"] is False
    cycle = json.loads((root / "cycle-0000" / "cycle.json").read_text())
    assert all(row["execution_stage"] == "planned" for row in cycle["rows"])

def test_planning_stops_after_one_cycle_and_leaves_checkpoint_untouched(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=1)
    root = tmp_path / "out"
    assert driver.main(["--exploratory-profile", str(profile), "--cycle-id", CYCLE,
                        "--output-root", str(root), "--max-cycles", "2",
                        "--max-total-inputs", "2"]) == 0
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["stop_reason"] == "execute_false_planned_only"
    assert len(journal["cycles"]) == 1
    # A campaign-wide cap must not enlarge the profile's per-batch budget.
    assert journal["total_selected"] == 1
    checkpoint = (root / "cycle-0000" / "checkpoint.json").read_bytes()
    assert json.loads(checkpoint)["state"]["continuation"]["budget"]["selected"] == 1
    assert not (root / "cycle-0001").exists()

def test_resume_from_external_checkpoint(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=2)
    seed_root = tmp_path / "seed"
    assert driver.main(["--exploratory-profile", str(profile), "--cycle-id", CYCLE,
                        "--output-root", str(seed_root), "--max-cycles", "1"]) == 0
    checkpoint = seed_root / "cycle-0000" / "checkpoint.json"
    before = checkpoint.read_bytes()
    out = tmp_path / "resumed"
    assert driver.main(["--exploratory-profile", str(profile), "--cycle-id", CYCLE,
                        "--output-root", str(out), "--resume-from", str(checkpoint),
                        "--max-cycles", "1", "--max-total-inputs", "3"]) == 0
    cycle = json.loads((out / "cycle-0000" / "cycle.json").read_text())
    assert cycle["resume_origin"] is not None
    assert cycle["budget"]["selected"] == 3  # 2 inherited + 1 new selection
    assert len(cycle["rows"]) == 1
    first_cycle = json.loads((seed_root / "cycle-0000" / "cycle.json").read_text())
    assert cycle["run_id"] != first_cycle["run_id"]
    assert checkpoint.read_bytes() == before

@pytest.mark.parametrize("extra", [["--max-cycles", "0"], ["--max-total-inputs", "0"],
                                   ["--max-wall-seconds", "0"],
                                   ["--max-wall-seconds", "nan"],
                                   ["--max-wall-seconds", "inf"]])
def test_invalid_caps_rejected(monkeypatch, tmp_path, extra):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path)
    with pytest.raises(SystemExit):
        driver.main(["--exploratory-profile", str(profile), "--cycle-id", CYCLE,
                     "--output-root", str(tmp_path / "out")] + extra)
    assert not (tmp_path / "out").exists()

def test_nonempty_output_root_rejected(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path)
    root = tmp_path / "out"
    root.mkdir()
    (root / "keep.txt").write_text("user file")
    with pytest.raises(SystemExit):
        driver.main(["--exploratory-profile", str(profile), "--cycle-id", CYCLE,
                     "--output-root", str(root)])
    assert (root / "keep.txt").read_text() == "user file"


def test_executed_batches_keep_advancing_after_profile_input_cap(monkeypatch, tmp_path):
    """CLI -> canonical runner/checkpoint/raw/report; fixture runtime only."""
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=1)
    calls = []

    def runtime(config, output):
        calls.append(str(output))
        return adapter_runtime(config, output)

    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: runtime)
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--execute", "--seed", "17",
        "--max-cycles", "3",
    ]) == 1  # A bounded fixture run without a finding is not success.
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["stop_reason"] == "max_cycles_reached"
    assert [cycle["selected"] for cycle in journal["cycles"]] == [1, 2, 3]
    assert len(calls) == 3
    rows = [json.loads((root / f"cycle-{i:04d}" / "cycle.json").read_text())["rows"]
            for i in range(3)]
    assert all(len(batch) == 1 for batch in rows)
    executed = [batch[0] for batch in rows]
    assert all(row["actual_run"] is True for row in executed)
    assert all(row["evidence_origin"] == "offline_fixture" for row in executed)
    assert len({row["effective_input_sha256"] for row in executed}) == 3
    assert journal["total_selected"] == 3


def test_executed_batches_renew_time_allowance_without_resetting_checkpoint(monkeypatch, tmp_path):
    from types import SimpleNamespace
    import r2f.campaign.runner as runner
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=5)
    doc = json.loads(profile.read_text())
    doc["budget"]["max_seconds"] = 1.0
    profile.write_text(json.dumps(doc))
    clock = [0.0]
    timer = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(driver, "time", timer)
    monkeypatch.setattr(runner, "time", timer)
    calls = []

    def runtime(config, output):
        result = adapter_runtime(config, output)
        calls.append(str(output))
        clock[0] += 1.0
        return result

    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: runtime)
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--execute", "--seed", "17",
        "--max-cycles", "3",
    ]) == 1
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["stop_reason"] == "max_cycles_reached"
    assert len(calls) == 3
    cycles = [json.loads((root / f"cycle-{i:04d}" / "cycle.json").read_text())
              for i in range(3)]
    assert [cycle["budget"]["elapsed_sec"] for cycle in cycles] == [1.0, 2.0, 3.0]
    assert [cycle["budget"]["max_seconds"] for cycle in cycles] == [1.0, 2.0, 3.0]
    assert all(cycle["profile"]["budget"]["max_seconds"] == 1.0 for cycle in cycles)
    assert [cycle["budget"]["selected"] for cycle in cycles] == [1, 2, 3]


def test_wall_cap_prevents_another_dispatch_inside_a_batch(monkeypatch, tmp_path):
    from types import SimpleNamespace
    import r2f.campaign.runner as runner
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=5)
    clock = [0.0]
    timer = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(driver, "time", timer)
    monkeypatch.setattr(runner, "time", timer)
    calls = []

    def runtime(config, output):
        result = adapter_runtime(config, output)
        calls.append(str(output))
        clock[0] += 1.0
        return result

    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: runtime)
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--execute", "--seed", "17",
        "--max-cycles", "3", "--max-wall-seconds", "1",
    ]) == 1
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert len(calls) == 1
    assert journal["stop_reason"] == "wall_clock_cap_reached"
    assert journal["total_selected"] == 1
    assert len(journal["cycles"]) == 1


def test_wall_cap_includes_runtime_initialization(monkeypatch, tmp_path):
    from types import SimpleNamespace
    import r2f.campaign.runner as runner
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=5)
    clock = [0.0]
    timer = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(driver, "time", timer)
    monkeypatch.setattr(runner, "time", timer)
    calls = []

    def runtime(config, output):
        calls.append(str(output))
        return adapter_runtime(config, output)

    def initialize_runtime(_boundary):
        clock[0] = 1.1
        return runtime

    monkeypatch.setattr(driver, "runtime_for_boundary", initialize_runtime)
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--execute", "--seed", "17",
        "--max-cycles", "3", "--max-wall-seconds", "1",
    ]) == 1
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert calls == []
    assert journal["stop_reason"] == "wall_clock_cap_reached"
    assert journal["total_selected"] == 0
    assert journal["final_cycle"]["selected"] == 0
    assert journal["final_cycle"]["actual"] == 0


def test_interrupt_preserves_completed_progress_and_active_checkpoint(monkeypatch, tmp_path):
    from r2f.campaign.checkpoint import load_checkpoint
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=1)
    calls = []
    active_journals = []

    def runtime(config, output):
        calls.append(str(output))
        if len(calls) == 2:
            active_journals.append(json.loads((root / "campaign-journal.json").read_text()))
            raise KeyboardInterrupt("fixture interruption during submitted attempt")
        return adapter_runtime(config, output)

    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: runtime)
    root = tmp_path / "out"
    with pytest.raises(KeyboardInterrupt):
        driver.main([
            "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
            "--output-root", str(root), "--execute", "--seed", "17",
            "--max-cycles", "3",
        ])
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["status"] == "interrupted"
    assert journal["stop_reason"] == "interrupted"
    assert journal["total_selected"] == 1  # Only completed cycle totals are claimed.
    assert len(journal["cycles"]) == 1
    assert journal["active_cycle"]["index"] == 1
    active = root / "cycle-0001" / "checkpoint.json"
    assert journal["resume_checkpoint"] == str(active)
    # A hard process kill cannot run the exception handler: the previously
    # persisted journal must already point at the active attempt, not old work.
    assert active_journals[0]["resume_checkpoint"] == str(active)
    assert active.is_file()
    # An interrupted submitted attempt is NOT automatically replayed as new.
    with pytest.raises(ValueError, match="resume_pending_execution_uncertain"):
        load_checkpoint(active, profile=json.loads(profile.read_text()), cycle_id=CYCLE,
                        source_manifest=SOURCE, output_dir=tmp_path / "unsafe-resume")
    first = json.loads((root / "cycle-0000" / "cycle.json").read_text())
    assert first["budget"]["actual"] == 1
    assert Path(first["rows"][0]["raw_path"]).is_file()
    assert len(calls) == 2


def test_bfs_profile_uses_existing_scheduler_and_frontier(monkeypatch, tmp_path):
    from test_model_search_frontier import CYCLE as bfs_cycle, profile as bfs_profile

    driver = load_driver(monkeypatch)
    doc = bfs_profile()
    doc["budget"]["max_inputs"] = 2
    path = tmp_path / "bfs.json"
    path.write_text(json.dumps(doc))
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(path), "--cycle-id", bfs_cycle,
        "--output-root", str(root),
    ]) == 0
    cycle = json.loads((root / "cycle-0000" / "cycle.json").read_text())
    assert cycle["selection_log"]["policy"] == "bfs"
    assert cycle["search_summary"]["mode"] == "input_search_bfs"
    assert cycle["budget"]["selected"] == 2
    assert cycle["budget"]["actual"] == 0


def test_source_pin_mismatch_aborts_before_runtime_and_keeps_journal(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path)
    changed = dict(SOURCE, head="changed-fixture-head")
    monkeypatch.setattr("r2f.campaign.runner.source_manifest", lambda _repo: changed)
    calls = []
    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: lambda *args: calls.append(args))
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--execute", "--max-cycles", "3",
    ]) == 1
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["status"] == "aborted"
    assert journal["stop_reason"] == "aborted:source_repo_HEAD_or_behavior_tree_changed"
    assert journal["cycles"] == []
    assert calls == []


def test_external_resume_at_total_cap_does_not_create_an_empty_batch(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=1)
    first = tmp_path / "first"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(first),
    ]) == 0
    checkpoint = first / "cycle-0000" / "checkpoint.json"
    before = checkpoint.read_bytes()
    root = tmp_path / "resumed"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--resume-from", str(checkpoint),
        "--max-total-inputs", "1", "--max-cycles", "3",
    ]) == 0
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["stop_reason"] == "total_input_cap_reached"
    assert journal["total_selected"] == 1
    assert journal["cycles"] == []
    assert journal["active_cycle"] is None
    assert not (root / "cycle-0000").exists()
    assert checkpoint.read_bytes() == before


def test_total_cap_clips_the_last_batch_instead_of_enlarging_the_first(monkeypatch, tmp_path):
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path, max_inputs=2)
    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: adapter_runtime)
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root), "--execute", "--seed", "17",
        "--max-cycles", "5", "--max-total-inputs", "3",
    ]) == 1
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["stop_reason"] == "total_input_cap_reached"
    assert [cycle["selected"] for cycle in journal["cycles"]] == [2, 3]
    assert [cycle["actual"] for cycle in journal["cycles"]] == [2, 3]
    assert not (root / "cycle-0002").exists()


def test_planning_source_abort_returns_failure_instead_of_success(monkeypatch, tmp_path):
    driver = load_driver(monkeypatch)
    profile = write_profile(tmp_path)
    monkeypatch.setattr("r2f.campaign.runner.source_manifest",
                        lambda _repo: dict(SOURCE, head="changed-fixture-head"))
    root = tmp_path / "out"
    assert driver.main([
        "--exploratory-profile", str(profile), "--cycle-id", CYCLE,
        "--output-root", str(root),
    ]) == 1
    journal = json.loads((root / "campaign-journal.json").read_text())
    assert journal["status"] == "aborted"
    assert journal["cycles"] == []


def test_prepared_input_can_finish_at_its_existing_selection_cap(monkeypatch, tmp_path):
    from test_exploratory_checkpoint import run_cycle
    from test_feedback_epoch_runner import adapter_runtime

    driver = load_driver(monkeypatch)
    profile_path = write_profile(tmp_path, max_inputs=1)
    doc = json.loads(profile_path.read_text())

    class PreparedPause(BaseException):
        pass

    def pause_after_saved_plan(hook):
        def wrapped(payload):
            hook(payload)
            if payload["phase"] == "planned":
                raise PreparedPause()
        return wrapped

    prepared = tmp_path / "prepared"
    with pytest.raises(PreparedPause):
        run_cycle(prepared, doc, maximum=1, hook_wrapper=pause_after_saved_plan)
    checkpoint = prepared / "checkpoint.json"
    before = checkpoint.read_bytes()
    saved = json.loads(before)["state"]["continuation"]
    assert saved["pending_selection"] is not None
    assert saved["budget"]["selected"] == 1
    assert saved["budget"]["attempted"] == 0
    original_row = json.loads(next((prepared / "cases").glob("*/row.json")).read_text())
    calls = []

    def runtime(config, output):
        calls.append(str(output))
        return adapter_runtime(config, output)

    monkeypatch.setattr(driver, "runtime_for_boundary", lambda _boundary: runtime)
    root = tmp_path / "resumed"
    assert driver.main([
        "--exploratory-profile", str(profile_path), "--cycle-id", CYCLE,
        "--output-root", str(root), "--resume-from", str(checkpoint),
        "--execute", "--max-total-inputs", "1", "--max-cycles", "3",
    ]) == 1
    assert len(calls) == 1
    result = json.loads((root / "cycle-0000" / "cycle.json").read_text())
    assert result["budget"]["selected"] == result["budget"]["actual"] == 1
    assert result["rows"][0]["effective_input_sha256"] == original_row["effective_input_sha256"]
    assert result["cycle_budget"]["selected"] == 0
    assert not (root / "cycle-0001").exists()
    assert checkpoint.read_bytes() == before
