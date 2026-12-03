"""Synthetic raw consumer regressions; no DDS or real execution qualification."""
import pytest

from r2f.runtime.topology_operator_application import audit_operator_application
from r2f.runtime.topology_route import audit_topology_application
from test_topology_operator_application import _rewrite_raw
from test_topology_operator_route_integration import (
    _synthetic_formal_gate_input, _mocked_formal_audit,
)
from test_topology_operator_application import _run, _public_schema_fixture_events


def _direct_pair_events(plan, result):
    events = _public_schema_fixture_events(plan, result)
    created = [e for e in events if e['event'] == 'endpoint_created']
    for row in events:
        row['test_kind'] = 'synthetic_pair_response_not_execution_evidence'
        if row['event'] == 'match_snapshot':
            token = next(e for e in created if e['logical_id'] == row['logical_id']
                         and e['generation'] == row['generation'])
            live = [e for e in created if e['event_index'] < row['event_index']
                    and not any(r['event'] in {'worker_exit', 'endpoint_destroyed', 'topology_endpoint_destroyed'}
                                and r.get('logical_id') == e['logical_id'] and r.get('generation') == e['generation']
                                for r in events[e['event_index'] + 1:row['event_index']])]
            peers = [e['endpoint_gid'] for e in live
                     if e['topic'] == token['topic'] and e['logical_id'][0] != token['logical_id'][0]]
            row.update(peer_proof_source='dds_matched_endpoint_api', peer_gids_complete=True,
                       matched_peer_gids=peers, matched_count=len(peers))
    return events


def _case(tmp_path, pair='BB'):
    plan, config, result = _run(tmp_path, [{'operator_id': 'relation.pair', 'context': {'pair': pair}}])
    return plan, config, result, _direct_pair_events(plan, result)


def _audit_case(plan, config, events):
    return audit_operator_application(config['input_layer_receipts'], events,
                                      plan.final_config['topology_program'], fixture=False)[0]


def test_relation_auditor_consumes_raw_pair_proof_without_granting_execution(tmp_path):
    plan, config, _, events = _case(tmp_path)
    record = _audit_case(plan, config, events)
    assert record['status'] == 'artifact_application_observed', record
    assert record['observed_effect']['status'] == 'matched', record['observed_effect']
    assert record['relation_effect_proven'] is True
    assert record['effect_observation'] == 'observed_pair_match_at_snapshots'
    assert record['observed_effect']['causal_change_proven'] is False
    assert not record['effect_observed']
    assert not record['hit'] and not record['execution_evidence'] and not record['candidate_eligible']


def _break_last_snapshot(events, fault):
    observation = [e for e in events if e['event'] == 'topology_pair_observation'][-1]
    pointer = observation['pairs'][0]
    chain = {e['event']: e for e in events if e.get('logical_id') == pointer['writer']
             and e.get('command_id') == pointer['writer_match_command_id']}
    if fault == 'reused_prior_window':
        earlier = [e for e in events if e['event'] == 'topology_pair_observation'][0]
        pointer.update(earlier['pairs'][0])
    elif fault == 'request_before_window_time':
        earlier = [e for e in events if e['event'] == 'topology_pair_observation'][-2]
        # Index order still looks fresh; the window opens after these requests.
        earlier['monotonic_ns'] = observation['monotonic_ns'] - 1
    elif fault == 'missing_ack':
        chain['command_done']['event'] = 'not_a_snapshot_ack'
    elif fault == 'wrong_generation':
        pointer['writer_generation'] += 1
    elif fault == 'wrong_gid':
        pointer['writer_gid'] = 'f' * 32
    elif fault == 'incomplete_peer_list':
        chain['match_snapshot']['peer_gids_complete'] = False
    elif fault == 'cross_run':
        chain['match_snapshot']['run_id'] = 'another-run'
    elif fault == 'cross_domain':
        chain['match_snapshot']['domain_id'] += 1
    elif fault == 'cross_clock':
        chain['match_snapshot']['monotonic_clock_identity'] = {'boot_id': 'another-boot'}
    elif fault == 'early_request':
        chain['topology_snapshot_requested']['monotonic_ns'] = 0
    elif fault == 'late_ack':
        chain['command_done']['monotonic_ns'] = observation['monotonic_ns'] + 1
    elif fault == 'one_sided_peer':
        chain['match_snapshot'].update(matched_peer_gids=[], matched_count=0)
    elif fault == 'graph_scope_missing':
        chain['graph_snapshot']['subscriptions'] = []
    else:
        raise AssertionError(fault)


@pytest.mark.parametrize('fault', [
    'missing_ack', 'wrong_generation', 'wrong_gid', 'incomplete_peer_list',
    'cross_run', 'cross_domain', 'cross_clock', 'early_request', 'late_ack',
    'one_sided_peer', 'graph_scope_missing', 'reused_prior_window',
    'request_before_window_time',
])
def test_later_incomplete_pair_snapshot_cannot_fall_back_to_earlier_match(tmp_path, fault):
    plan, config, _, events = _case(tmp_path)
    _break_last_snapshot(events, fault)
    record = _audit_case(plan, config, events)
    assert record['status'] == 'artifact_application_observed'
    assert record['observed_effect']['status'] == 'unknown', record
    assert record['relation_effect_proven'] is False
    assert any(p['status'] == 'matched' for p in record['observed_effect']['snapshots'])
    assert record['observed_effect']['reasons']
    assert not record['effect_observed'] and not record['candidate_eligible']


def test_snapshot_absence_is_observed_without_persistent_nonmatch_or_pass(tmp_path):
    plan, config, _, events = _case(tmp_path, pair='BR')
    for row in events:
        if row['event'] == 'match_snapshot':
            row.update(matched_peer_gids=[], matched_count=0)
    record = _audit_case(plan, config, events)
    assert record['dds_contract']['status'] == 'incompatible'
    assert record['observed_effect']['status'] == 'unmatched'
    assert record['relation_effect_proven'] is True
    assert record['effect_observation'] == 'observed_pair_nonmatch_at_snapshots'
    assert 'finite_snapshot_absence_not_persistent_nonmatch' in record['observed_effect']['limitations']
    assert not record['effect_observed'] and not record['candidate_eligible']


def test_observed_match_does_not_replace_incompatible_prediction_or_grant_candidate(tmp_path):
    plan, config, _, events = _case(tmp_path, pair='BR')
    record = _audit_case(plan, config, events)
    assert record['dds_contract']['status'] == 'incompatible'
    assert record['observed_effect']['status'] == 'matched'
    assert record['effect_observation'] == 'observed_pair_match_at_snapshots'
    assert not record['candidate_eligible'] and not record['effect_observed']


def test_aggregate_and_projected_pair_status_cannot_substitute_for_direct_proof(tmp_path):
    plan, config, _, events = _case(tmp_path)
    for row in events:
        if row['event'] == 'match_snapshot':
            for key in ('peer_proof_source', 'peer_gids_complete', 'matched_peer_gids'):
                row.pop(key)
        if row['event'] == 'topology_pair_observation':
            for pair in row['pairs']:
                pair.update(status='matched', identity_basis='direct_bidirectional_matched_peer_api')
    record = _audit_case(plan, config, events)
    assert record['observed_effect']['status'] == 'unknown'
    assert not record['relation_effect_proven'] and not record['effect_observed']


def test_pair_effect_stays_artifact_only_without_formal_execution_qualification(tmp_path):
    plan, config, result, events = _case(tmp_path)
    for row in events:
        if row['event'] == 'topology_provenance':
            row.update(fixture=False, runtime_kind='ros2_public_api')
    _rewrite_raw(result, lambda unused: events)
    audit = audit_topology_application(plan, config['input_layer_receipts'], result)
    layer = audit['layers'][0]
    assert layer['relation_effect_proven'] is True
    assert not layer['effect_observed'] and not audit['mutation_receipt']['effect_observed']
    assert not layer['execution_evidence'] and not audit['candidate_eligible']


@pytest.mark.parametrize('broken', [False, True])
def test_mocked_formal_route_requires_raw_pair_proof_for_effect_receipt(tmp_path, broken):
    # Only the formal gate branch is mocked; this is not a measured live run.
    plan, config, result, _ = _case(tmp_path)
    _synthetic_formal_gate_input(plan, result)
    events = _direct_pair_events(plan, result)
    origin = next(e for e in events if e['event'] == 'endpoint_created')
    # The older mocked-gate fixture prepends controller rows without identity.
    # Supply that fixture identity; production canonical checks remain strict.
    for row in events:
        if row.get('run_id') is None:
            row.update({k: origin[k] for k in ('run_id', 'domain_id', 'monotonic_clock_identity')})
    if broken:
        _break_last_snapshot(events, 'incomplete_peer_list')
    _rewrite_raw(result, lambda unused: events)
    audit = _mocked_formal_audit(plan, config, result)
    layer = audit['layers'][0]
    assert layer['hit'] is True, audit
    assert layer['effect_observed'] is (not broken), audit
    assert layer['operator_application']['effect_observed'] is (not broken)
    assert audit['mutation_receipt']['effect_observed'] is (not broken)
    assert not audit['candidate_eligible']
    indices = {ref['event_index'] for ref in layer['raw_refs']}
    assert set(layer['observed_effect']['raw_refs']) <= indices


def test_n_endpoint_relation_uses_direct_pair_membership_not_counts(tmp_path):
    from test_topology_operator_application import _config
    from r2f.runtime.ros2_pair import run_pair
    from r2f.runtime.topology_worker import OfflineTopologyBackend
    plan, config = _config([{'operator_id': 'relation.pair', 'context': {'pair': 'BB'}}], writers=2, readers=2)
    result = run_pair(config, tmp_path, topology_backend=OfflineTopologyBackend())
    events = _direct_pair_events(plan, result)
    record = _audit_case(plan, config, events)
    assert record['relation_effect_proven'] is True, record
    assert record['observed_effect']['status'] == 'matched'
    assert all(p['fact']['identity_basis'] == 'direct_bidirectional_matched_peer_api'
               for p in record['observed_effect']['snapshots'])
    assert not record['effect_observed'] and not record['candidate_eligible']


def test_current_generation_snapshots_cannot_fill_missing_predecessor_response(tmp_path):
    plan, config, result = _run(tmp_path, [
        {'operator_id': 'relation.pair', 'context': {'pair': 'BB'}},
        {'operator_id': 'generation.action'},
    ])
    events = _direct_pair_events(plan, result)
    generations = {eid: max(e['generation'] for e in events
                           if e['event'] == 'endpoint_created' and e['logical_id'] == eid)
                   for eid in ('w0', 'r0')}
    assert 2 in generations.values()
    for row in events:
        if row['event'] == 'topology_pair_observation' and any(
                p['writer_generation'] != generations['w0'] or p['reader_generation'] != generations['r0']
                for p in row['pairs']):
            row['event'] = 'predecessor_pair_observation_not_captured'
    record = _audit_case(plan, config, events)
    assert record['status'] == 'artifact_application_observed', record
    assert record['relation_effect_proven'] is False
    assert 'relation_pair_generation_snapshot_missing' in record['observed_effect']['reasons']
    assert any(p['status'] == 'matched' for p in record['observed_effect']['snapshots'])
    assert not record['effect_observed']
