"""Model all declared inputs; reject unobservable chains before carrier dispatch."""
from copy import deepcopy
import json
from unittest.mock import Mock, patch

import pytest

from r2f.campaign.topology_search import _search_plan
from r2f.modules.s1 import topology_model as model
from r2f.reports.run_report import audit_exploratory_report


def request(op, slot, **context):
    return {'operator_id': op, 'slot_id': 'S1.topology.' + slot, 'context': context}


def reader():
    p = model.generate_program(5, writers=0, readers=1)
    p['endpoints'][0]['qos']['reliability'] = 'best_effort'
    return p


BAD_CHAINS = [
    ([request('env.resource', 'environment', key='filter_support')],
     'operator_application_auditor_not_implemented:env.resource'),
    ([request('env.delay', 'qos.deadline'), request('timing.shift', 'qos.deadline', offset_sec=0.3)],
     'configuration_effect_overridden_by_later_layer:r0:qos:deadline_sec'),
    ([request('param.enum', 'qos.reliability', enum_value='reliable'),
      request('param.enum', 'qos.reliability', enum_value='best_effort'),
      request('queue.depth', 'qos.depth', boundary_class='neighbor')],
     'configuration_effect_overridden_by_later_layer:r0:qos:reliability'),
]


@pytest.mark.parametrize('requests,reason', BAD_CHAINS)
def test_declared_but_unrunnable_chain_remains_modelable(requests, reason):
    assert len(_search_plan(reader(), requests, rng_seed=17).operations) == len(requests)


@pytest.mark.parametrize('requests,reason', BAD_CHAINS)
def test_static_execution_admission_names_the_blocker(requests, reason):
    from r2f.runtime.topology_route import topology_application_admission_reason
    plan = _search_plan(reader(), requests, rng_seed=17)
    assert topology_application_admission_reason(plan) == reason


def test_independent_fields_and_noop_accounting_remain_expressible():
    from r2f.runtime.topology_route import topology_application_admission_reason
    p = reader()
    requests = [request('param.enum', 'qos.reliability', enum_value='reliable'),
                request('queue.depth', 'qos.depth', boundary_class='neighbor')]
    plan = _search_plan(p, requests, rng_seed=17)
    assert topology_application_admission_reason(plan) is None
    assert plan.final_config['topology_program']['endpoints'][0]['qos']['reliability'] == 'reliable'
    cancelled = [requests[0], request('param.enum', 'qos.reliability', enum_value='best_effort')]
    noop = _search_plan(deepcopy(p), cancelled, rng_seed=17)
    assert noop.final_config['topology_program'] == p
    assert topology_application_admission_reason(noop) is None


def chain_profile(requests):
    from test_model_search_topology_operators import subset
    from test_model_search_topology_chains import profile
    if len(requests) == 1:
        req = requests[0]
        return subset(req['operator_id'], req['slot_id'].removeprefix('S1.topology.'), req['context'])
    length = len(requests)
    name = ['two', 'three'][length - 2] + '.multiface'
    doc = profile(length, classes={name}, seed='topology.reader_only')
    doc['topology_search']['samples'][0]['layers'] = [
        dict(req, class_id='handler_rng' if not req['context'] else 'explicit_' + str(index))
        for index, req in enumerate(requests)]
    return doc


def blocked_cycle(out, doc, runtime, boundary='host'):
    from r2f.campaign import runner
    from r2f.campaign.checkpoint import make_checkpoint_hook
    from test_model_search_topology import SOURCE, CYCLE, fresh
    # Fixture identity only. The tripwire runtime must never be called.
    source = dict(SOURCE, source_frozen=True, dirty_behavior_paths=[], head='a' * 40)
    hook = make_checkpoint_hook(out, profile=doc, cycle_id=CYCLE, source_manifest=source)
    with patch.object(runner, 'source_manifest', return_value=source), \
         patch.object(runner, 'runtime_for_boundary', return_value=runtime):
        return runner.run_exploratory_cycle(out, **fresh(doc), profile=doc, runtime=runtime,
            execute=True, max_inputs=1, run_id=out.name, runtime_boundary=boundary,
            checkpoint_hook=hook)


@pytest.mark.parametrize('boundary', ['host', 'isolated_netns'])
@pytest.mark.parametrize('requests,reason', BAD_CHAINS)
def test_unrunnable_input_is_audited_without_submission_or_global_abort(tmp_path, requests, reason, boundary):
    runtime = Mock(side_effect=AssertionError('unrunnable input reached carrier'))
    result = blocked_cycle(tmp_path / 'blocked', chain_profile(requests), runtime, boundary)
    runtime.assert_not_called()
    assert result['abort'] is None
    assert result['budget']['attempted'] == result['budget']['actual'] == 0
    row, = result['rows']
    assert row['reason_code'] == 'topology_execution_not_admitted'
    assert row['execution_blocker_reason'] == reason
    assert row['execution_stage'] == 'planned' and row['actual_run'] is False
    assert row['candidate_eligible'] is row['feedback_eligible'] is row['seal_eligible'] is False
    case = tmp_path / 'blocked' / 'cases' / row['cell_id']
    assert {p.name for p in case.iterdir()} == {'row.json', 'mutation_plan.json'}
    task, = result['selection_log']['frontier']['tasks']
    assert task['generation_outcome'] == 'new_input' and task['status'] == 'rejected'
    assert not any(event['action'] == 'submit' for event in result['selection_log']['frontier']['journal'])
    assert audit_exploratory_report(result['report_path'])['evidence_valid']


def test_blocker_reason_is_independently_regenerated(tmp_path):
    requests, _ = BAD_CHAINS[0]
    result = blocked_cycle(tmp_path / 'forged', chain_profile(requests), Mock())
    path = tmp_path / 'forged' / 'report.json'
    report = json.loads(path.read_text())
    row, = report['rows']
    row['execution_blocker_reason'] = 'forged'
    (tmp_path / 'forged' / 'cases' / row['cell_id'] / 'row.json').write_text(json.dumps(row))
    from r2f.reports.run_report import exploratory_report_digest
    report['report_sha256'] = exploratory_report_digest(report)
    audit = audit_exploratory_report(result['report_path'], report=report)
    assert not audit['evidence_valid']
    assert any('regeneration_mismatch' in error for error in audit['errors'])


def test_fastdds_blackbox_multi_endpoint_gap_is_retained_before_dispatch(tmp_path):
    from test_model_search_topology_operators import subset
    doc = subset('queue.depth')
    doc['rmws'] = ['rmw_fastrtps_cpp']
    runtime = Mock(side_effect=AssertionError('unobservable input reached carrier'))
    result = blocked_cycle(tmp_path / 'peer-gap', doc, runtime)
    runtime.assert_not_called()
    row, = result['rows']
    assert result['abort'] is None
    assert row['reason_code'] == 'topology_execution_not_admitted'
    assert row['execution_blocker_reason'] == 'fastdds_blackbox_directed_pair_matching_unavailable'
    assert row['actual_run'] is row['candidate_eligible'] is row['seal_eligible'] is False
    assert result['budget']['attempted'] == result['budget']['actual'] == 0
    case = tmp_path / 'peer-gap' / 'cases' / row['cell_id']
    assert {p.name for p in case.iterdir()} == {'row.json', 'mutation_plan.json'}
    assert audit_exploratory_report(result['report_path'])['evidence_valid']


@pytest.mark.parametrize('writers,readers,rmw,mode,separate_topics,blocked', [
    (2, 2, 'rmw_fastrtps_cpp', 'blackbox', False, True),
    (2, 1, 'rmw_fastrtps_cpp', 'blackbox', False, True),
    (1, 1, 'rmw_fastrtps_cpp', 'blackbox', False, False),
    (2, 0, 'rmw_fastrtps_cpp', 'blackbox', False, False),
    (2, 2, 'rmw_fastrtps_cpp', 'blackbox', True, False),
    (2, 2, 'rmw_cyclonedds_cpp', 'blackbox', False, False),
    (2, 2, 'rmw_fastrtps_cpp', 'instrumentation', False, False),
])
def test_observation_admission_only_names_the_known_route_gap(
        writers, readers, rmw, mode, separate_topics, blocked):
    from r2f.runtime.topology_route import topology_execution_admission_reason
    p = model.generate_program(5, writers=writers, readers=readers)
    for ep in p['endpoints']:
        ep['topic'] = '/r2f/topic' + (ep['logical_id'][1:] if separate_topics else '')
    plan = _search_plan(p, [request('queue.depth', 'qos.depth', boundary_class='neighbor')], rng_seed=17)
    reason = topology_execution_admission_reason(plan, {'rmw': rmw, 'observation_mode': mode})
    assert reason == ('fastdds_blackbox_directed_pair_matching_unavailable' if blocked else None)
    # No blocker does not qualify instrumentation, runtime, matching or delivery.
    assert model.validate_program(plan.final_config['topology_program'])['execution_evidence'] is False


def test_sequential_writer_reuse_does_not_require_multiwriter_observation():
    from r2f.runtime.topology_route import topology_execution_admission_reason
    p = model.generate_program(5, writers=2, readers=1)
    for ep in p['endpoints']:
        ep['topic'] = '/r2f/topic'
    creates = {a['endpoint_id']: a for a in p['actions'] if a['op'] == 'create'}
    p['actions'] = [creates['w0'], creates['r0'],
        {'action_id': 'retire_w0', 'op': 'destroy', 'endpoint_id': 'w0', 'generation': 1,
         'params': {}, 'depends_on': []}, creates['w1'], p['actions'][-1]]
    plan = _search_plan(p, [request('queue.depth', 'qos.depth', boundary_class='neighbor')], rng_seed=17)
    assert topology_execution_admission_reason(plan, {'rmw': 'rmw_fastrtps_cpp'}) is None


def test_blackbox_observation_gap_does_not_restrict_plan_only_generation(tmp_path):
    from test_model_search_topology import run
    from test_model_search_topology_operators import subset
    doc = subset('queue.depth')
    doc['rmws'] = ['rmw_fastrtps_cpp']
    result = run(tmp_path / 'model-only', doc, maximum=1)
    row, = result['rows']
    assert row.get('execution_blocker_reason') is None
    assert len(row['mutation_plan']['final_config']['topology_program']['endpoints']) == 8
    assert row['actual_run'] is False
    # This plan-only fixture deliberately uses an unfrozen source identity.
    assert audit_exploratory_report(result['report_path'])['errors'] == ['exploratory_source_not_frozen']
