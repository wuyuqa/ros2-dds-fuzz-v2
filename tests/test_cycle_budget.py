"""Monotonic cycle budgets and accounting, no real runtime/campaign."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from r2f.campaign.feedback import FeedbackLog
from r2f.campaign.runner import ExploratoryCycleError, run_exploratory_cycle
from r2f.campaign.scheduler import ExploratoryScheduler
from test_fuzz_feedback_loop import (make_effective_corpus as make_corpus,
                                     make_corpus as authored_corpus, profile)
from test_feedback_epoch_runner import FIXTURE_SOURCE, adapter_runtime


class CycleBudget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clock = 100.0
        for p in (patch("r2f.campaign.runner.source_manifest", return_value=FIXTURE_SOURCE),
                  patch("r2f.campaign.runner.time.monotonic", side_effect=lambda: self.clock)):
            p.start(); self.addCleanup(p.stop)
        self.index = 0

    def run_cycle(self, p=None, *, scheduler=None, feedback=None, corpus=None, **kwargs):
        c = corpus if corpus is not None else make_corpus()
        f = feedback if feedback is not None else FeedbackLog()
        s = scheduler if scheduler is not None else ExploratoryScheduler(c, f, rng_seed=7, warmup=0)
        self.index += 1
        return run_exploratory_cycle(self.root/str(self.index), corpus=c, feedback=f, scheduler=s,
                                     profile=p or profile(), run_id="budget"+str(self.index), **kwargs)

    def test_profile_limits_and_explicit_override(self):
        p = profile(); p["budget"] = {"max_inputs": 2, "warmup_inputs": 1}
        result = self.run_cycle(p)
        self.assertEqual(len(result["rows"]), 2)
        self.assertEqual(result["budget"]["selected"], 2)
        self.assertEqual([s["phase"] for s in result["selection_log"]["selections"]],
                         ["warmup", "exploratory"])
        result = self.run_cycle(p, max_inputs=1)
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["budget"]["actual"], 0)

    def test_deadline_during_generation_aborts_before_runtime(self):
        p = profile(); p["budget"] = {"max_inputs": 2, "max_seconds": 1}
        calls = []
        def hook(payload):
            if payload["phase"] == "planned":
                self.clock += 2
        def runtime(config, output_dir):
            calls.append(config)
            return adapter_runtime(config, output_dir)
        result = self.run_cycle(p, execute=True, runtime=runtime, checkpoint_hook=hook)
        self.assertEqual(calls, [])
        self.assertEqual(result["stop_reason"], "cycle_deadline_reached")
        row = result["rows"][0]
        self.assertEqual(row["execution_stage"], "aborted")
        self.assertEqual(row["abort_reason"], "cycle_deadline_reached")
        self.assertFalse(row["actual_run"])
        self.assertEqual(result["budget"]["attempted"], 0)
        self.assertEqual(result["budget"]["actual"], 0)
        self.assertEqual(result["budget"]["unique_actual"], 0)
        from r2f.reports.run_report import audit_report
        audit = audit_report(result["report_path"])
        # This legacy fixture is deliberately unfrozen; stopping must not
        # weaken that independent gate or add a spurious missing-runtime error.
        self.assertEqual(audit["errors"], ["exploratory_source_not_frozen"])

    def test_isolated_deadline_before_dispatch_is_not_a_boundary_failure(self):
        # Synthetic clock/source; the canonical boundary is a forbidden call.
        # No namespace, ROS, raw observation or execution qualification is made.
        from r2f.reports.run_report import audit_report
        from test_model_search_topology import narrowed, fresh
        for kind, phase in ((kind, phase) for kind in ("parameter", "topology")
                            for phase in ("planned", "submitted")):
            with self.subTest(kind=kind, phase=phase):
                self.clock = 100.0
                p = profile() if kind == "parameter" else narrowed()
                p["budget"] = {"max_inputs": 2, "max_seconds": 1}
                state = {} if kind == "parameter" else fresh(p)
                def hook(payload):
                    if ((phase == "planned" and payload["phase"] == "planned")
                            or (phase == "submitted" and payload.get("submission_state") == "submitted")):
                        self.clock += 2
                source = dict(FIXTURE_SOURCE, source_frozen=True, dirty_behavior_paths=[])
                with patch("r2f.campaign.runner.source_manifest", return_value=source), \
                     patch("r2f.runtime.execution_boundary.run_isolated_runtime",
                           side_effect=AssertionError("no runtime after deadline")) as runtime:
                    result = self.run_cycle(p, **state, execute=True, runtime=runtime,
                        runtime_boundary="isolated_netns", checkpoint_hook=hook)
                self.assertEqual(runtime.call_count, 0)
                self.assertIsNone(result["abort"])
                self.assertEqual(result["stop_reason"], "cycle_deadline_reached")
                self.assertEqual(result["budget"]["attempted"], 0)
                self.assertEqual(result["budget"]["actual"], 0)
                row = result["rows"][0]
                self.assertFalse(row["actual_run"])
                self.assertEqual(row["execution_stage"], "aborted")
                self.assertFalse(any(row["mutation_receipt"].values()))
                self.assertEqual(row["boundary_qualification"]["status"], "not_applicable")
                self.assertFalse(row["boundary_qualification"]["eligible"])
                self.assertFalse(row["boundary_qualification"]["real_runtime_attempt"])
                audit = audit_report(result["report_path"])
                self.assertTrue(audit["evidence_valid"], audit["errors"])
                if kind == "topology" and phase == "submitted":
                    # An attempted carrier can have actual_run=False. Its
                    # directory, even empty or a dangling symlink, disqualifies
                    # the no-dispatch terminal on an independent cold audit.
                    directory = Path(row["runtime_result_path"]).parent
                    for residual in ("directory", "symlink"):
                        with self.subTest(residual=residual):
                            if residual == "directory":
                                directory.mkdir()
                            else:
                                directory.symlink_to("missing-runtime", target_is_directory=True)
                            self.assertFalse(audit_report(result["report_path"])["evidence_valid"])
                            directory.rmdir() if residual == "directory" else directory.unlink()
                    self.assertTrue(audit_report(result["report_path"])["evidence_valid"])
                    capsule = Path(row["replay_path"])
                    capsule.write_text("{}")
                    self.assertFalse(audit_report(result["report_path"])["evidence_valid"])

    def test_checkpoint_time_is_part_of_deadline_before_carrier(self):
        p = profile(); p["budget"] = {"max_inputs": 2, "max_seconds": 1}
        calls = []
        def hook(payload):
            if payload.get("submission_state") == "submitted":
                self.clock += 2
        def forbidden(config, output_dir):
            calls.append(config)
            raise AssertionError("no runtime after checkpoint consumed deadline")
        result = self.run_cycle(p, execute=True, runtime=forbidden, checkpoint_hook=hook)
        self.assertEqual(calls, [])
        self.assertEqual(result["stop_reason"], "cycle_deadline_reached")
        self.assertEqual(result["budget"]["attempted"], 0)
        self.assertEqual(result["budget"]["actual"], 0)

    def test_completed_raw_retained_no_next_runtime_after_deadline(self):
        p = profile(); p["budget"] = {"max_inputs": 3, "max_seconds": 1}
        calls = []
        def runtime(config, output_dir):
            calls.append(config)
            observed = adapter_runtime(config, output_dir)
            self.clock += 2
            return observed
        result = self.run_cycle(p, execute=True, runtime=runtime)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result["stop_reason"], "cycle_deadline_reached")
        self.assertEqual(result["budget"]["actual"], 1)
        self.assertTrue(Path(result["rows"][0]["raw_path"]).is_file())
        self.assertEqual(result["budget"]["elapsed_sec"], 2)

    def test_empty_deadline_report_requires_canonical_final_checkpoint(self):
        # Synthetic clock/source and forbidden runtime; no live qualification.
        import itertools
        import json
        from r2f.campaign.checkpoint import load_checkpoint, make_checkpoint_hook
        from r2f.core.evidence import canonical_hash
        from r2f.reports.run_report import audit_report, exploratory_report_digest
        from test_boundary_attempt_accounting import setup_state
        for kind, resumed in itertools.product(("parameter", "topology"), (False, True)):
            with self.subTest(kind=kind, resumed=resumed):
                doc, state, cycle_id, _ = setup_state(kind)
                doc["budget"] = {"max_inputs": 2, "max_seconds": 1}
                source = dict(FIXTURE_SOURCE, source_frozen=True, dirty_behavior_paths=[])
                out = self.root / (kind + str(resumed))
                with patch("r2f.campaign.runner.source_manifest", return_value=source):
                    if resumed:
                        seed = self.root / (kind + "-seed")
                        hook = make_checkpoint_hook(seed, profile=doc, cycle_id=cycle_id,
                                                    source_manifest=source)
                        run_exploratory_cycle(seed, **state, profile=doc, max_inputs=1,
                                              checkpoint_hook=hook, run_id=seed.name)
                        state = load_checkpoint(seed / "checkpoint.json", profile=doc,
                            cycle_id=cycle_id, source_manifest=source, output_dir=out)
                    hook = make_checkpoint_hook(out, profile=doc, cycle_id=cycle_id,
                        source_manifest=source, continuation=state["continuation"])
                    ticks = itertools.chain([100.0], itertools.repeat(102.0))
                    with patch("r2f.campaign.runner.time.monotonic", side_effect=lambda: next(ticks)), \
                         patch("r2f.runtime.execution_boundary.run_isolated_runtime",
                               side_effect=AssertionError("empty cycle cannot dispatch")) as runtime:
                        result = run_exploratory_cycle(out, **state, profile=doc,
                            execute=True, runtime=runtime, runtime_boundary="isolated_netns",
                            checkpoint_hook=hook, run_id=out.name)
                    runtime.assert_not_called()
                self.assertEqual(result["rows"], [])
                self.assertEqual(result["stop_reason"], "cycle_deadline_reached")
                self.assertTrue(all(result["cycle_budget"][key] == 0 for key in
                    ("selected", "planned", "generated", "attempted", "actual", "executed")))
                audit = audit_report(result["report_path"])
                self.assertTrue(audit["evidence_valid"], audit["errors"])
                self.assertFalse(audit["sealed"])
                # Residual runtime evidence outside cases/ also invalidates an
                # input-only terminal; a label cannot make those bytes vanish.
                residual = out / "raw.jsonl"
                residual.write_text('{"event":"synthetic_runtime_start"}\n')
                try:
                    self.assertFalse(audit_report(result["report_path"])["evidence_valid"])
                finally:
                    residual.unlink()
                if kind == "topology" and resumed:
                    report_path = Path(result["report_path"])
                    original_report = report_path.read_bytes()
                    claimed = json.loads(original_report)
                    claimed["candidate_stop"] = {"stop_reason": "candidate_found"}
                    claimed["report_sha256"] = exploratory_report_digest(claimed)
                    report_path.write_text(json.dumps(claimed))
                    self.assertFalse(audit_report(report_path)["evidence_valid"])
                    report_path.write_bytes(original_report)
                    # A rehashed terminal label alone cannot replace proof.
                    checkpoint = out / "checkpoint.json"
                    before = checkpoint.read_bytes()
                    data = json.loads(before)
                    data["state"]["continuation"]["stop_reason"] = "max_inputs_reached"
                    data["checkpoint_sha256"] = canonical_hash({k:v for k,v in data.items()
                                                              if k != "checkpoint_sha256"})
                    checkpoint.write_text(json.dumps(data))
                    self.assertFalse(audit_report(result["report_path"])["evidence_valid"])
                    checkpoint.write_bytes(before)
                    (out / "cases").mkdir()
                    self.assertFalse(audit_report(result["report_path"])["evidence_valid"])
                    (out / "cases").rmdir()
                    checkpoint.unlink()
                    self.assertFalse(audit_report(result["report_path"])["evidence_valid"])

    def test_cumulative_deadline_no_selection_on_resume(self):
        p = profile(); p["budget"] = {"max_inputs": 3, "max_seconds": 1}
        c, f = make_corpus(), FeedbackLog()
        s = ExploratoryScheduler(c, f, rng_seed=7, warmup=0)
        state = {"budget": {"selected": 1, "elapsed_sec": 1.1}}
        result = self.run_cycle(p, corpus=c, feedback=f, scheduler=s, continuation=state)
        self.assertEqual(result["rows"], [])
        self.assertEqual(s.selection_log, [])
        self.assertEqual(result["stop_reason"], "cycle_deadline_reached")

    def test_rejections_count_selection_not_actual_and_rows_not_duplicated(self):
        p = profile(); p["surfaces"] = ["not-in-corpus"]
        result = self.run_cycle(p, max_inputs=2)
        self.assertEqual(len(result["rows"]), 2)
        self.assertEqual(result["budget"]["selected"], 2)
        self.assertEqual(result["budget"]["planned"], 2)
        self.assertEqual(result["budget"]["generated"], 0)
        self.assertEqual(result["budget"]["unique_inputs"], 0)
        self.assertEqual(result["budget"]["actual"], 0)
        self.assertEqual(result["budget"]["unique_actual"], 0)

    def test_repeated_input_is_not_a_distinct_input(self):
        corpus = make_corpus()
        first = next(iter(corpus.entries))
        corpus.entries = {first: corpus.entries[first]}
        with patch("r2f.campaign.runner._derive_rng_seed", return_value=123):
            result = self.run_cycle(corpus=corpus, max_inputs=2)
        self.assertEqual(result["budget"]["selected"], 2)
        self.assertEqual(result["budget"]["generated"], 2)
        self.assertEqual(result["budget"]["unique_inputs"], 1)
        self.assertEqual(result["budget"]["unique_actual"], 0)

    def test_repeated_authored_noop_is_not_generated_or_a_distinct_input(self):
        corpus = authored_corpus()
        record = next(r for r in corpus.entries.values()
                      if r["surface_id"] == "P01" and r["boundary_class"] == "finite")
        corpus.entries = {record["content_sha256"]: record}
        calls = []
        def forbidden(config, output_dir):
            calls.append(config)
            raise AssertionError("repeated no-op cannot invoke runtime")
        with patch("r2f.campaign.runner._derive_rng_seed", return_value=123):
            result = self.run_cycle(corpus=corpus, max_inputs=2,
                                    execute=True, runtime=forbidden)
        self.assertEqual(calls, [])
        self.assertEqual(len(result["rows"]), 2)
        self.assertEqual(result["rejected"], result["rows"])
        self.assertEqual(result["budget"]["selected"], 2)
        self.assertEqual(result["budget"]["planned"], 2)
        for key in ("generated", "unique_inputs", "attempted", "actual", "unique_actual"):
            self.assertEqual(result["budget"][key], 0, key)
        self.assertTrue(all(r["reason_code"] == "no_effective_input" and
                            r["binding"]["status"] == "not_executed" and
                            not r["actual_run"] for r in result["rows"]))
        self.assertFalse(list(self.root.rglob("capsule.json")))

    def test_invalid_budgets_fail_closed(self):
        for budget in ({"max_inputs": 0}, {"max_inputs": True}, {"max_seconds": 0},
                       {"max_seconds": float("inf")}, {"max_seconds": None, "warmup_inputs": -1},
                       {"warmup_inputs": True}):
            with self.subTest(budget=budget):
                p = profile(); p["budget"] = budget
                with self.assertRaises((ExploratoryCycleError, ValueError)):
                    self.run_cycle(p)

    def test_chain_whitelist_rejects_undeclared_later_layers(self):
        p = profile(); p.update(surfaces=["P01"], chain_length=2)
        c = make_corpus()
        # Remove other entry surfaces; contract itself still has compatible W02.
        c.entries = {h: r for h, r in c.entries.items() if r["surface_id"] == "P01"}
        result = self.run_cycle(p, corpus=c, max_inputs=1)
        self.assertEqual(result["rows"][0]["generation_status"], "rejected")
        self.assertIn("chain_length_not_composable", result["rows"][0]["reason_code"])
        self.assertEqual(result["budget"]["actual"], 0)


if __name__ == "__main__":
    unittest.main()
