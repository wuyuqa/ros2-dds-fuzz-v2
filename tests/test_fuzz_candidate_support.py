"""Canonical exploratory attribution and stop contracts, strictly offline.

Raw fixtures exercise the real runner/ingest/report path. They never establish
SUT responsibility, independent executions, a new finding or runtime eligibility.
"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from r2f.campaign.feedback import FeedbackLog
from r2f.campaign.runner import ExploratoryCycleError, run_exploratory_cycle
from r2f.campaign.scheduler import ExploratoryScheduler
from r2f.campaign.sut_support import (DEFAULT_CONFIRM_REPEATS, POLICY_SCHEMA,
                                      policy_from, validate_policy)
from test_feedback_epoch_runner import FIXTURE_SOURCE, adapter_runtime
from test_fuzz_feedback_loop import make_effective_corpus, profile

def dropped_receive(config, output_dir):
    """Fixture with one post-match receive removed (a synthetic delivery loss).

    The marker is synthetic fixture metadata, not proof of an independent
    execution or SUT responsibility.
    """
    result = adapter_runtime(config, output_dir)
    events = result["events"]
    indexes = [i for i, event in enumerate(events)
               if event["event"] == "receive" and event.get("phase") == "post_match"]
    events.append({"event": "attempt_marker", "attempt_cell_id": config["cell_id"],
                   "event_index": len(events), "time_ns": 0, "monotonic_ns": 0,
                   "run_id": config["run_id"], "domain_id": config["domain_id"],
                   "role": "controller", "rmw_identifier": None, "pid": 9000,
                   "endpoint_generation": None})
    if indexes:
        events.pop(indexes[len(indexes) // 2])
        for index, event in enumerate(events):
            event["event_index"] = index
        raw = Path(result["raw_path"])
        raw.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))
        result["raw_sha256"] = hashlib.sha256(raw.read_bytes()).hexdigest()
    return result

def healthy(config, output_dir):
    return adapter_runtime(config, output_dir)

class _Harness:
    """One temp root + patched source manifest for a single offline cycle."""

    def __init__(self, test):
        self.temporary = tempfile.TemporaryDirectory()
        test.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        patcher = mock.patch("r2f.campaign.runner.source_manifest",
                             return_value=FIXTURE_SOURCE)
        patcher.start()
        test.addCleanup(patcher.stop)

    def run_cycle(self, name, *, runtime=dropped_receive, doc=None, max_inputs=1,
                  corpus=None, **kwargs):
        corpus = corpus or make_effective_corpus()
        feedback = FeedbackLog()
        scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=4, warmup=0)
        return run_exploratory_cycle(
            self.root / name, corpus=corpus, feedback=feedback, scheduler=scheduler,
            profile=doc or profile(), execute=True, runtime=runtime,
            run_id="support-" + name, max_inputs=max_inputs, **kwargs)

class CandidatePolicyValidation(unittest.TestCase):
    def test_omitted_policy_keeps_historical_defaults(self):
        self.assertEqual(policy_from({}), {"schema": POLICY_SCHEMA,
                                           "confirm_repeats": DEFAULT_CONFIRM_REPEATS,
                                           "stop_on_candidate": False})

    def test_invalid_policy_is_rejected(self):
        for value in ({"schema": POLICY_SCHEMA, "confirm_repeats": True,
                       "stop_on_candidate": False},
                      {"schema": POLICY_SCHEMA, "confirm_repeats": 0},
                      {"schema": "other", "confirm_repeats": 0, "stop_on_candidate": False},
                      {"schema": POLICY_SCHEMA, "confirm_repeats": 0,
                       "stop_on_candidate": "yes"}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_policy(value)

    def test_cli_override_wins_over_profile(self):
        doc = {"candidate_policy": {"schema": POLICY_SCHEMA, "confirm_repeats": 0,
                                    "stop_on_candidate": False}}
        self.assertEqual(policy_from(doc)["confirm_repeats"], 0)
        self.assertTrue(policy_from(doc, stop_on_candidate=True)["stop_on_candidate"])
        with self.assertRaisesRegex(ValueError, "inline_confirmation_unsupported"):
            policy_from(doc, confirm_repeats=1)

class RunnerAttribution(unittest.TestCase):
    def test_executed_fail_is_attributed_and_stays_deferred_for_fixture(self):
        result = _Harness(self).run_cycle("attribution")
        row = result["rows"][0]
        self.assertEqual(row["oracle_verdict"], "fail")
        self.assertEqual((row["triage_disposition"], row["responsibility_layer"],
                          row["reason_code"]), ("deferred", "observation",
                                                "attribution_insufficient"))
        self.assertFalse(row["candidate_eligible"])
        self.assertNotIn("sut_support", row)
        self.assertNotIn("attribution_upgrade", row)
        ledger = json.loads((_root_for(result) / "candidate_ledger.json").read_text())
        self.assertEqual(ledger["natural_candidate_count"], 0)

    def test_inline_confirmation_rejected_before_output_or_runtime(self):
        harness = _Harness(self)
        doc = profile()
        doc["candidate_policy"] = {"schema": POLICY_SCHEMA, "confirm_repeats": 1,
                                   "stop_on_candidate": False}
        calls = []
        with self.assertRaisesRegex(ExploratoryCycleError, "inline_confirmation_unsupported"):
            harness.run_cycle("inline-repeat-refused", doc=doc,
                              runtime=lambda *args: calls.append(args))
        self.assertEqual(calls, [])
        self.assertFalse((harness.root / "inline-repeat-refused").exists())

    def test_repeated_failures_do_not_replace_canonical_attribution(self):
        calls = []
        def runtime(config, output_dir):
            calls.append(config["cell_id"])
            return dropped_receive(config, output_dir)
        result = _Harness(self).run_cycle("repeated-originals", runtime=runtime, max_inputs=2)
        self.assertEqual(len(calls), result["budget"]["attempted"])
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(row["triage_disposition"] == "deferred" for row in result["rows"]))
        self.assertTrue(all(row["candidate_eligible"] is False for row in result["rows"]))
        self.assertTrue(all("attribution_upgrade" not in row for row in result["rows"]))
        ledger = json.loads((_root_for(result) / "candidate_ledger.json").read_text())
        self.assertEqual(ledger["natural_candidate_count"], 0)

    def test_stop_on_anomaly_ends_cycle_after_first_named_fail(self):
        result = _Harness(self).run_cycle("anomaly", max_inputs=4, stop_on_anomaly=True)
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["stop_reason"], "anomaly_found")
        self.assertEqual(result["candidate_stop"]["cell_id"], result["rows"][0]["cell_id"])

    def test_stop_on_candidate_does_not_stop_on_unsupported_fixture_fail(self):
        doc = profile()
        doc["candidate_policy"] = {"schema": POLICY_SCHEMA, "confirm_repeats": 0,
                                   "stop_on_candidate": True}
        result = _Harness(self).run_cycle("candidate-gate", doc=doc, max_inputs=2)
        # Canonical controls/provenance keep fixture anomalies deferred.
        self.assertEqual(len(result["rows"]), 2)
        self.assertIsNone(result["candidate_stop"])
        self.assertTrue(all(row["triage_disposition"] == "deferred"
                            for row in result["rows"]))

    def test_stop_with_checkpoint_hook_keeps_checkpoint_schema_valid(self):
        from r2f.campaign.checkpoint import make_checkpoint_hook
        from test_exploratory_checkpoint import CYCLE, profile as checkpoint_profile
        harness = _Harness(self)
        doc = checkpoint_profile()
        doc["budget"].update(max_inputs=3, warmup_inputs=0)
        from r2f.campaign.corpus import corpus_from_profile
        corpus = corpus_from_profile(doc, cycle_id=CYCLE)
        feedback = FeedbackLog()
        scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17, warmup=0)
        out = harness.root / "hooked"
        hook = make_checkpoint_hook(out, profile=doc, cycle_id=CYCLE,
                                    source_manifest=FIXTURE_SOURCE, continuation=None)
        result = run_exploratory_cycle(
            out, corpus=corpus, feedback=feedback, scheduler=scheduler,
            profile=doc, execute=True, runtime=healthy,
            run_id="hooked", max_inputs=3, stop_on_anomaly=True,
            checkpoint_hook=hook)
        self.assertEqual(result["stop_reason"], "max_inputs_reached")
        checkpoint = json.loads((out / "checkpoint.json").read_text())
        continuation = checkpoint["state"]["continuation"]
        self.assertEqual(continuation["phase"], "final")
        self.assertEqual(continuation["stop_reason"], "max_inputs_reached")
        self.assertEqual(len(checkpoint["state"]["scheduler"]["selections"]), 3)

    def test_without_stop_flags_cycle_keeps_running_to_budget(self):
        result = _Harness(self).run_cycle("no-stop", max_inputs=2)
        self.assertEqual(len(result["rows"]), 2)
        self.assertEqual(result["stop_reason"], "max_inputs_reached")
        self.assertIsNone(result["candidate_stop"])

    def test_invalid_candidate_policy_rejected_before_output(self):
        doc = profile()
        doc["candidate_policy"] = {"schema": POLICY_SCHEMA, "confirm_repeats": -1,
                                   "stop_on_candidate": False}
        corpus = make_effective_corpus()
        feedback = FeedbackLog()
        scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=4, warmup=0)
        with tempfile.TemporaryDirectory() as temp, self.assertRaises(ExploratoryCycleError):
            run_exploratory_cycle(Path(temp) / "bad", corpus=corpus, feedback=feedback,
                                  scheduler=scheduler, profile=doc, execute=False)

def _root_for(result):
    return Path(result["rows"][0]["replay_path"]).parent.parent.parent


def test_source_drift_at_recorded_checkpoint_outranks_anomaly_stop(monkeypatch, tmp_path):
    import copy
    from r2f.campaign.corpus import corpus_from_profile
    from test_exploratory_checkpoint import CYCLE, SOURCE, profile as checkpoint_profile

    changed = [False]
    monkeypatch.setattr("r2f.campaign.runner.source_manifest", lambda _repo:
                        dict(SOURCE, head="changed") if changed[0] else copy.deepcopy(SOURCE))
    doc = checkpoint_profile()
    doc["budget"].update(max_inputs=1, warmup_inputs=0)
    corpus = corpus_from_profile(doc, cycle_id=CYCLE)
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17, warmup=0)

    def checkpoint(payload):
        if payload["phase"] == "recorded":
            changed[0] = True

    result = run_exploratory_cycle(
        tmp_path / "source-drift", corpus=corpus, feedback=feedback, scheduler=scheduler,
        profile=doc, execute=True, runtime=dropped_receive, max_inputs=1,
        stop_on_anomaly=True, checkpoint_hook=checkpoint)
    assert result["stop_reason"] == "source_repo_HEAD_or_behavior_tree_changed"
    assert result["abort"]["reason_code"] == "source_repo_HEAD_or_behavior_tree_changed"
    assert result["candidate_stop"] is None
    assert result["rows"][0]["oracle_verdict"] == "fail"


def test_undeclared_confirmation_does_not_dispatch_hidden_runtime_attempts(monkeypatch, tmp_path):
    from r2f.campaign.corpus import corpus_from_profile
    from test_exploratory_checkpoint import CYCLE, SOURCE, profile as checkpoint_profile

    monkeypatch.setattr("r2f.campaign.runner.source_manifest", lambda _repo: dict(SOURCE))
    doc = checkpoint_profile()
    doc["budget"].update(max_inputs=1, warmup_inputs=0)
    corpus = corpus_from_profile(doc, cycle_id=CYCLE)
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17, warmup=0)
    calls = []

    def runtime(config, output):
        calls.append(str(output))
        return dropped_receive(config, output)

    result = run_exploratory_cycle(
        tmp_path / "one-attempt", corpus=corpus, feedback=feedback, scheduler=scheduler,
        profile=doc, execute=True, runtime=runtime, max_inputs=1, stop_on_anomaly=True)
    assert len(calls) == result["budget"]["attempted"] == 1
    row = result["rows"][0]
    assert row["triage_disposition"] == "deferred"
    assert row["candidate_eligible"] is False
    assert "confirmation_repeats" not in row
    assert "attribution_upgrade" not in row
