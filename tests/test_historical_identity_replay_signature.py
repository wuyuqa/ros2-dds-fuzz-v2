"""Offline semantic comparison models, never real DDS or candidate evidence.

The existing fake backend retains offline_fake/test_fixture markers. Only the
public signature comparison seam is modeled; live qualification is not granted.
"""
from copy import deepcopy
import json

import pytest

from r2f.core import ReplayCapsule, Scenario
from r2f.core.candidate import _validate_topology_admission
from r2f.core.replay import conformance_signature
from r2f.campaign.replay import _replay_config
from r2f.campaign.topology_adapter import TopologyFactProducer
from r2f.modules.s1 import topology_model
from r2f.modules.s1.topology_input import make_topology_plan
from r2f.modules.s1.topology_oracles import TopologyOracle
from r2f.runtime.ros2_pair import run_pair
from test_identity_sut_input import REFERENCE
from test_participant_identity_input import IdentityFixture
from test_topology_conformance_signature import rewrite
from test_topology_candidate_identity import row
from test_topology_cycle import SOURCE, capsule_from_registry


@pytest.fixture
def benchmark(tmp_path):
    registry, original, _, _ = capsule_from_registry(1)
    program = topology_model.generate_program(7, writers=1, readers=1)
    program['identity_checks'] = {'initialization': 'fork_before_participant',
                                  'sut_environment': deepcopy(REFERENCE)}
    plan = make_topology_plan(program, [{'operator_id': 'action.insert'}], rng_seed=7)
    scenario = Scenario(original.target, 'rmw_cyclonedds_cpp', 'mutated', 0, seed=7, mutation_plan=plan)
    prepared = registry.get_services(scenario.target_id).mutation_provider.prepare_plan(scenario, plan)
    capsule = ReplayCapsule.from_scenario(scenario, source_manifest=SOURCE,
        final_input=plan.final_config, input_layer_receipts=prepared['input_layer_receipts'], origin_domain=80)
    config = _replay_config(capsule, 'offline-historical-signature', 80, SOURCE)
    runtime = run_pair(config, tmp_path, topology_backend=IdentityFixture())
    for event in runtime['events']:
        if event['event'] == 'participant_identity_initialization':
            probe = event['observation']
            probe['contract'] = deepcopy(program['identity_checks'])
            parent, child = probe['processes']
            # Preserve each process' chronology while modeling inherited IDs.
            for parent_phase, child_phase in zip(parent['phases'], child['phases']):
                original, copied = parent_phase['participants'][0], child_phase['participants'][0]
                copied['participant_created']['guid'] = original['participant_created']['guid']
                for field in ('participant_gid', 'local_gid', 'entity_identities'):
                    copied['ownership'][field] = deepcopy(original['ownership'][field])
                copied['ownership']['instance_identity']['samples'] = deepcopy(
                    original['ownership']['instance_identity']['samples'])
            for rendezvous, phase in zip(probe['rendezvous'], child['phases']):
                child_phase = deepcopy(phase)
                child_phase.pop('closed_monotonic_ns')
                child_phase.update(cleanup=[], cleanup_complete=False)
                rendezvous['child_phase'] = child_phase
    # Persist authored receipts before the real raw-to-facts resolver reads them.
    from r2f.core.evidence import raw_sha256
    from pathlib import Path
    raw = Path(runtime['raw_path'])
    raw.write_text(''.join(json.dumps(e) + '\n' for e in runtime['events']))
    runtime['raw_sha256'] = raw_sha256(raw)
    facts = TopologyFactProducer().produce({'events': runtime['events'], 'runtime': runtime, 'config': config})
    # Explicitly modeled health for the signature contract, as in existing tests.
    facts.update(fixture=False, candidate_eligible=True, diagnostic_valid=True,
        execution_evidence=True, source_provenance_qualified=True, environment_healthy=True,
        process_healthy=True, preconditions_reached=True, observation_complete=True,
        endpoint_identity_complete=True)
    oracle = TopologyOracle().evaluate(scenario, facts)
    assert oracle['verdict'] == 'fail', oracle
    assert oracle['candidate_assessment']['blockers'] == ['not_historical_benchmark']
    row = dict(run_id=config['run_id'], target_id=scenario.target_id, target_revision=0,
        execution_stage='judged', actual_run=True, arm='mutated', candidate_eligible=False,
        input_identity_schema='r2f.input-identity/v2', effective_input_sha256=capsule.input['effective_input_sha256'],
        final_input=deepcopy(plan.final_config), raw_path=runtime['raw_path'],
        raw_sha256=runtime['raw_sha256'], typed_facts=facts, oracle=oracle,
        oracle_verdict=oracle['verdict'], rule_id=oracle['rule_id'],
        mutation_receipt={k: True for k in ('carrier_admitted', 'configured', 'applied', 'hit', 'effect_observed')})
    for event in runtime['events']:
        event.update(fixture=False, test_fixture='offline-historical-signature')
    rewrite(row, runtime['events'])
    return row


def test_historical_failure_can_be_compared_without_candidate_admission(benchmark):
    before = deepcopy(benchmark)
    signature = conformance_signature(benchmark, comparison_only=True)
    assert signature is not None
    assert signature['oracle_verdict'] == 'fail'
    assert any(a['residual'] == 'topology.identity_mismatch'
               for a in signature['typed_anomaly_signature'])
    assert conformance_signature(benchmark) is None
    with pytest.raises(ValueError, match='qualification not granted'):
        _validate_topology_admission(benchmark)
    assert benchmark == before


@pytest.mark.parametrize('damage', [
    'candidate_label', 'oracle_candidate_label', 'typed_health', 'preconditions',
    'no_hit', 'no_effect', 'fixture', 'tool_error', 'observer_dropped', 'observer_incomplete',
    'raw_hash', 'raw_claim', 'unknown_identity', 'wrong_rule', 'extra_residual',
    'missing_manifest', 'bad_manifest_hash', 'missing_initialization',
])
def test_comparison_mode_keeps_evidence_and_admission_denials_closed(benchmark, damage):
    row = benchmark
    if damage == 'candidate_label': row['candidate_eligible'] = True
    elif damage == 'oracle_candidate_label': row['oracle']['candidate_eligible'] = True
    elif damage == 'typed_health': row['typed_facts']['candidate_eligible'] = False
    elif damage == 'preconditions': row['typed_facts']['preconditions_reached'] = False
    elif damage == 'no_hit': row['mutation_receipt']['hit'] = False
    elif damage == 'no_effect': row['mutation_receipt']['effect_observed'] = False
    elif damage == 'fixture': row['typed_facts']['fixture'] = True
    elif damage == 'tool_error': row['typed_facts']['tool_error'] = True
    elif damage == 'observer_dropped': row['observer_dropped'] = True
    elif damage == 'observer_incomplete': row['observer_complete'] = False
    elif damage == 'raw_hash': row['raw_sha256'] = '0' * 64
    elif damage == 'raw_claim': row['typed_facts']['participant_identity']['conflicts'][0]['value'] = 'f' * 32
    elif damage == 'unknown_identity': row['typed_facts']['participant_identity']['unknown_reasons'].append('incomplete')
    elif damage == 'wrong_rule': row['oracle']['rule_role'] = 'diagnostic'
    elif damage == 'extra_residual': row['oracle']['forbidden_residuals'].append('topology.closed_delivery_gap')
    elif damage == 'missing_manifest': del row['final_input']['topology_program']['identity_checks']['sut_environment']
    elif damage == 'bad_manifest_hash': row['final_input']['topology_program']['identity_checks']['sut_environment']['sha256'] = 'bad'
    else:
        from pathlib import Path
        events = [json.loads(line) for line in Path(row['raw_path']).read_text().splitlines()]
        next(e for e in events if e['event'] == 'participant_identity_initialization')['event'] = 'missing'
        rewrite(row, events)
    assert conformance_signature(row, comparison_only=True) is None


def test_comparison_mode_does_not_open_unqualified_natural_failures(row):
    from test_topology_conformance_signature import model
    model(row)
    row['candidate_eligible'] = False
    assert conformance_signature(row, comparison_only=True) is None


def test_historical_signature_ignores_process_local_values_but_retains_collision_kind(benchmark):
    from pathlib import Path
    from r2f.campaign.participant_identity import rebuild_participant_identity
    signature = conformance_signature(benchmark, comparison_only=True)
    assert signature is not None
    events = [json.loads(line) for line in Path(benchmark['raw_path']).read_text().splitlines()]

    def change_local_values(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in ('guid', 'gid', 'participant_gid', 'local_gid') and isinstance(item, str):
                    value[key] = f'{int(item, 16) + 100000000:032x}'
                elif key == 'instance_id' and type(item) is int:
                    value[key] += 100000000
                else:
                    change_local_values(item)
        elif isinstance(value, list):
            for item in value:
                change_local_values(item)

    # Change only initialization identity values, preserving each collision.
    for event in events:
        if event['event'] == 'participant_identity_initialization':
            change_local_values(event['observation'])
    rewrite(benchmark, events)
    identity = rebuild_participant_identity(events, benchmark['final_input']['topology_program'],
        {'run_id': benchmark['run_id'], 'domain_id': 80}, benchmark['raw_path'], benchmark['raw_sha256'])
    benchmark['typed_facts']['participant_identity'] = identity
    assert identity['status'] == 'conflict' and identity['unknown_reasons'] == [], identity
    assert conformance_signature(benchmark, comparison_only=True) == signature


@pytest.mark.parametrize('mode', [None, 'typed_outcome_with_historical_identity_v1', 'unknown'])
def test_replay_attempt_versions_comparison_without_reinterpreting_old_failures(mode):
    from r2f.core.replay import validate_replay_attempt
    attempt = dict(attempt_id='offline', timestamp='2026-11-30T00:00:00Z',
                   status='inconclusive', failure_reason='preserved original failure')
    if mode is not None:
        attempt['signature_comparison_mode'] = mode
    if mode == 'unknown':
        with pytest.raises(ValueError, match='unsupported signature comparison mode'):
            validate_replay_attempt(attempt)
    else:
        assert validate_replay_attempt(attempt)


def test_historical_comparison_uses_the_first_fork_witness_not_later_rng_coincidences(benchmark):
    from pathlib import Path
    from r2f.campaign.participant_identity import rebuild_participant_identity
    signature = conformance_signature(benchmark, comparison_only=True)
    assert signature is not None
    events = [json.loads(line) for line in Path(benchmark['raw_path']).read_text().splitlines()]
    for event in events:
        if event['event'] != 'participant_identity_initialization':
            continue
        probe = event['observation']
        child_phase = probe['processes'][1]['phases'][1]
        participant = child_phase['participants'][0]
        # Remove only the later generation's inherited collision. Native DDS
        # threads can consume the two processes' RNG streams differently.
        def shift(value):
            if isinstance(value, dict):
                for key, item in value.items():
                    if key in ('guid', 'gid', 'participant_gid', 'local_gid') and isinstance(item, str):
                        value[key] = f'{int(item, 16) + 1000000000:032x}'
                    elif key == 'instance_id' and type(item) is int:
                        value[key] += 1000000000
                    else:
                        shift(item)
            elif isinstance(value, list):
                for item in value:
                    shift(item)
        shift(participant)
        snapshot = deepcopy(child_phase)
        snapshot.pop('closed_monotonic_ns')
        snapshot.update(cleanup=[], cleanup_complete=False)
        probe['rendezvous'][1]['child_phase'] = snapshot
    rewrite(benchmark, events)
    identity = rebuild_participant_identity(events, benchmark['final_input']['topology_program'],
        {'run_id': benchmark['run_id'], 'domain_id': 80}, benchmark['raw_path'], benchmark['raw_sha256'])
    assert identity['status'] == 'conflict' and identity['unknown_reasons'] == [], identity
    assert len(identity['conflicts']) < len(benchmark['typed_facts']['participant_identity']['conflicts'])
    benchmark['typed_facts']['participant_identity'] = identity
    assert conformance_signature(benchmark, comparison_only=True) == signature


@pytest.mark.parametrize('lost_witness', ['both', 'iid_only'])
def test_later_collisions_cannot_substitute_for_each_workers_initial_double_witness(benchmark, lost_witness):
    from pathlib import Path
    from r2f.campaign.participant_identity import rebuild_participant_identity
    events = [json.loads(line) for line in Path(benchmark['raw_path']).read_text().splitlines()]
    event = next(e for e in events if e['event'] == 'participant_identity_initialization')
    probe = event['observation']
    phase = probe['processes'][1]['phases'][0]
    participant = phase['participants'][0]
    if lost_witness == 'both':
        # Retain a valid ownership receipt but give the initial child unique IDs.
        from test_participant_identity_input import ownership
        old = participant['ownership']
        root, endpoint = f'{int(old["participant_gid"], 16) + 1000000000:032x}', f'{int(old["local_gid"], 16) + 1000000000:032x}'
        participant['ownership'] = ownership(endpoint, root,
            old['instance_identity']['samples'][0][0]['instance_id'] + 1000000000,
            handles=(old['participant_handle'], old['local_handle']), at=old['started_monotonic_ns'])
        participant['participant_created']['guid'] = root
    else:
        for sample in participant['ownership']['instance_identity']['samples']:
            for entity in sample:
                entity['instance_id'] += 1000000000
    snapshot = deepcopy(phase)
    snapshot.pop('closed_monotonic_ns')
    snapshot.update(cleanup=[], cleanup_complete=False)
    probe['rendezvous'][0]['child_phase'] = snapshot
    rewrite(benchmark, events)
    identity = rebuild_participant_identity(events, benchmark['final_input']['topology_program'],
        {'run_id': benchmark['run_id'], 'domain_id': 80}, benchmark['raw_path'], benchmark['raw_sha256'])
    assert identity['status'] == 'conflict' and identity['unknown_reasons'] == [], identity
    benchmark['typed_facts']['participant_identity'] = identity
    assert conformance_signature(benchmark, comparison_only=True) is None
