"""Public input/report regression: refused generation never needs DDS qualification."""
import json
from pathlib import Path
from unittest.mock import patch

from test_exploratory_checkpoint import SOURCE

from r2f.campaign.corpus import corpus_from_profile
from r2f.campaign.feedback import FeedbackLog
from r2f.campaign.runner import run_exploratory_cycle
from r2f.campaign.scheduler import ExploratoryScheduler
from r2f.reports.run_report import audit_report, boundary_qualification_for_row


ROOT = Path(__file__).resolve().parents[1]


def test_parameter_noop_rejections_are_independently_audited_without_runtime(tmp_path):
    profile = json.loads((ROOT / 'config/s1_fuzz/profiles/parameter.json').read_text())
    corpus = corpus_from_profile(profile, cycle_id='late-join-parameter')
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17,
                                     warmup=profile['budget']['warmup_inputs'])
    # An offline source observation only; this fixture never enters runtime.
    with patch('r2f.campaign.runner.source_manifest', return_value=SOURCE):
        cycle = run_exploratory_cycle(tmp_path, corpus=corpus, feedback=feedback,
            scheduler=scheduler, profile=profile, run_id='parameter-rejection',
            execute=False, max_inputs=1, runtime_boundary='isolated_netns')
    report = json.loads(Path(cycle['report_path']).read_text())
    rejected = [r for r in report['rows'] if r.get('reason_code') == 'no_effective_input']
    assert rejected
    for row in rejected:
        proof = boundary_qualification_for_row(tmp_path, row, report)
        assert proof['status'] == 'not_applicable'
        assert proof['eligible'] is False
        assert row['actual_run'] is False
        assert row['oracle_verdict'] == 'not_applicable'
    audit = audit_report(cycle['report_path'])
    assert not any(error.startswith(row['cell_id'] + ':')
                   for error in audit['errors'] for row in rejected)
    assert audit['evidence_valid'], audit['errors']


def test_default_short_recovery_profile_does_not_force_unschedulable_churn(tmp_path):
    profile = json.loads((ROOT / 'config/s1_fuzz/profiles/environment.json').read_text())
    corpus = corpus_from_profile(profile, cycle_id='recovery-single-window')
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17,
                                     warmup=profile['budget']['warmup_inputs'])
    with patch('r2f.campaign.runner.source_manifest', return_value=SOURCE):
        cycle = run_exploratory_cycle(tmp_path, corpus=corpus, feedback=feedback,
            scheduler=scheduler, profile=profile, run_id='short-recovery',
            execute=False, max_inputs=1)
    row = cycle['rows'][0]
    config = json.loads(Path(row['runtime_config_path']).read_text())
    assert 0 < config['drop_duration_sec'] <= 8.0
    # E01 varies the drop interval. Optional process churn is an independent
    # stimulus, whose startup/burst waits cannot fit this short-window profile.
    assert config.get('reader_recreate_in_window', False) is False
    assert config.get('publish_burst_in_window', False) is False
    assert row['mutation_plan']['operations'][0]['surface_id'] == 'E01'


def test_terminal_nohit_keeps_its_own_rejection_reason(tmp_path):
    from test_exploratory_checkpoint import profile
    from test_feedback_epoch_runner import adapter_runtime
    from r2f.core.evidence import raw_sha256

    doc = profile()
    corpus = corpus_from_profile(doc, cycle_id='late-endpoint-parameter')
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17,
                                     warmup=doc['budget']['warmup_inputs'])

    def nohit_runtime(config, directory):
        runtime = adapter_runtime(config, directory)
        runtime['mutation_receipt'].update(hit=False, effect_observed=False)
        for event in runtime['events']:
            if 'mutation_receipt' in event:
                event['mutation_receipt'].update(hit=False, effect_observed=False)
        raw = Path(runtime['raw_path'])
        raw.write_text(''.join(json.dumps(event, sort_keys=True) + '\n'
                               for event in runtime['events']))
        runtime['raw_sha256'] = raw_sha256(raw)
        return runtime

    # Only boundary classification is simulated. Canonical fixture ingest,
    # the runner, persisted corpus_offer and feedback accounting are real.
    # This fixture deliberately grants no real boundary/runtime qualification.
    def terminal_boundary(boundary, *, config=None, result=None, row=None, **kwargs):
        if row is None:
            return {'status': 'not_applicable', 'eligible': False}
        assert row.get('mutation_ineffective') is True, row
        assert row['execution_stage'] == 'reached'
        assert row['oracle_verdict'] == 'not_applicable'
        return {'status': 'terminal_unqualified', 'eligible': False,
                'continuation_eligible': True,
                'reason_code': 'isolated_boundary_mutation_ineffective',
                'errors': ['real_judged_execution_missing']}

    with patch('r2f.campaign.runner.source_manifest', return_value=SOURCE), \
         patch('r2f.campaign.runner.execution_boundary_qualification',
               side_effect=terminal_boundary):
        cycle = run_exploratory_cycle(tmp_path, corpus=corpus, feedback=feedback,
            scheduler=scheduler, profile=doc, run_id='terminal-nohit', execute=True,
            runtime=nohit_runtime, max_inputs=1)
    row = next(row for row in cycle['rows'] if row.get('actual_run'))
    assert cycle['abort'] is None
    assert row['corpus_offer'] == {'accepted': False, 'reason': 'mutation_ineffective'}
    assert all(row.get(key) is False for key in
               ('candidate_eligible', 'feedback_eligible', 'seal_eligible'))
    assert feedback.events and all(not event['coverage'] for event in feedback.events)
    persisted = json.loads((tmp_path / 'cases' / row['cell_id'] / 'row.json').read_text())
    assert persisted['corpus_offer'] == row['corpus_offer']
