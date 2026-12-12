"""Public input/report regression: refused generation never needs DDS qualification."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest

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


def nohit_runtime(config, directory):
    from test_feedback_epoch_runner import adapter_runtime
    from r2f.core.evidence import raw_sha256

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


def test_terminal_nohit_keeps_its_own_rejection_reason(tmp_path):
    from test_exploratory_checkpoint import profile

    doc = profile()
    corpus = corpus_from_profile(doc, cycle_id='late-endpoint-parameter')
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17,
                                     warmup=doc['budget']['warmup_inputs'])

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


def test_f2_invalid_anchor_rejection_is_independently_audited_without_runtime(tmp_path):
    profile = json.loads((ROOT / 'config/s1_fuzz/profiles/f2-windows.json').read_text())
    profile['profile_id'] += '-fastdds-workflow'
    profile['rmws'] = ['rmw_fastrtps_cpp']
    corpus = corpus_from_profile(profile, cycle_id='f2-e03-anchor')
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17,
                                     warmup=profile['budget']['warmup_inputs'])
    with patch('r2f.campaign.runner.source_manifest', return_value=SOURCE):
        cycle = run_exploratory_cycle(tmp_path, corpus=corpus, feedback=feedback,
            scheduler=scheduler, profile=profile, run_id='f2-anchor-rejection',
            execute=False, max_inputs=1, runtime_boundary='isolated_netns')
    report = json.loads(Path(cycle['report_path']).read_text())
    row = report['rows'][0]
    assert row['reason_code'] == 'f2_input_rejected:f2_previous_restore_anchor_requires_multiple_windows'
    assert row['mutation_plan'] is None
    assert row['actual_run'] is False
    assert row['execution_stage'] == 'planned'
    assert not row.get('candidate_eligible')
    proof = boundary_qualification_for_row(tmp_path, row, report)
    assert proof['status'] == 'not_applicable', proof
    assert proof['eligible'] is False
    audit = audit_report(cycle['report_path'])
    assert audit['evidence_valid'], audit['errors']
    # A no-execution label must not hide an attempted submission.
    case = tmp_path / 'cases' / row['cell_id']
    (case / 'submission_intent.json').write_text('{}')
    forged = audit_report(cycle['report_path'])
    assert forged['evidence_valid'] is False
    assert any('has_runtime_artifacts' in error for error in forged['errors'])


@pytest.mark.parametrize('cycle_id', ['late-endpoint-chain', 'late-join-chain'])
@pytest.mark.parametrize('damage', [None, 'extra_failure', 'boundary', 'source',
                                  'receipt', 'raw', 'capsule', 'candidate'])
def test_endpoint_chain_nohit_remains_unqualified_at_boundary(tmp_path, cycle_id, damage):
    from r2f.reports.run_report import execution_boundary_qualification

    profile = json.loads((ROOT / 'config/s1_fuzz/profiles/endpoint-chains.json').read_text())
    profile['rmws'] = ['rmw_cyclonedds_cpp']
    corpus = corpus_from_profile(profile, cycle_id=cycle_id)
    feedback = FeedbackLog()
    scheduler = ExploratoryScheduler(corpus, feedback, rng_seed=17,
                                     warmup=profile['budget']['warmup_inputs'])
    # Generate persisted raw/config/capsule through the public fixture seam.
    # Injected runtime stays on host; no fake enters the isolated live route.
    with patch('r2f.campaign.runner.source_manifest', return_value=SOURCE):
        cycle = run_exploratory_cycle(tmp_path, corpus=corpus, feedback=feedback,
            scheduler=scheduler, profile=profile, run_id='endpoint-nohit', execute=True,
            runtime=nohit_runtime, max_inputs=1)
    row = cycle['rows'][0]
    assert row['execution_stage'] == 'reached'
    assert row['oracle_verdict'] == 'not_applicable'
    config = json.loads(Path(row['runtime_config_path']).read_text())
    result = json.loads(Path(row['runtime_result_path']).read_text())
    # Only the lower artifact-qualification prerequisite is simulated here.
    # The public terminal classifier and canonical re-ingest remain real;
    # the resulting classification must still deny execution/candidate credit.
    prerequisite = {'real_ros_execution': False, 'real_runtime_attempt': True,
                    'qualification_errors': ['real_judged_execution_missing'],
                    'boundary_audit': {'valid': True}}
    if damage == 'extra_failure':
        prerequisite['qualification_errors'].append('worker_provenance_invalid')
    elif damage == 'boundary':
        prerequisite['boundary_audit']['valid'] = False
    elif damage == 'source':
        config['source_manifest']['head'] = 'different-source'
    elif damage == 'receipt':
        result['mutation_receipt']['hit'] = True
    elif damage == 'raw':
        with Path(row['raw_path']).open('a') as raw:
            raw.write('{}\n')
    elif damage == 'capsule':
        capsule_path = Path(row['replay_path'])
        capsule = json.loads(capsule_path.read_text())
        capsule['input']['effective_input_sha256'] = '0' * 64
        capsule_path.write_text(json.dumps(capsule))
    elif damage == 'candidate':
        row['candidate_eligible'] = True
    with patch('r2f.reports.run_report.source_manifest', return_value=SOURCE), \
         patch('r2f.campaign.replay._qualification', return_value=prerequisite):
        proof = execution_boundary_qualification('isolated_netns', config=config,
            result=result, row=row, formal_runtime=False,
            output_root=Path(row['runtime_result_path']).parent)
    assert proof['eligible'] is False
    if damage is not None:
        assert proof['status'] == 'invalid', proof
        assert proof['continuation_eligible'] is False
        return
    assert proof['status'] == 'terminal_unqualified', proof
    assert proof['continuation_eligible'] is True
    # The independent persisted-report consumer must make the same decision.
    # This stays an offline fixture with no judged/candidate/seal credit.
    from r2f.reports.exploratory_builder import qualify_f1_artifacts
    with patch('r2f.campaign.replay._qualification', return_value=prerequisite):
        artifacts = qualify_f1_artifacts(tmp_path, row, dict(cycle, runtime_boundary='isolated_netns'))
    assert artifacts['qualification']['continuation_eligible'] is True
    assert artifacts['qualification']['real_ros_execution'] is False
    assert all(row.get(k) is False for k in
               ('candidate_eligible', 'feedback_eligible', 'seal_eligible'))
