"""Historical SUT input follows the existing topology/capsule/report boundary."""
from copy import deepcopy

from r2f.core import ReplayCapsule, Scenario
from r2f.campaign.replay import _replay_config
from r2f.modules.s1 import topology_model as model
from r2f.modules.s1.topology_input import make_topology_plan
from test_topology_cycle import SOURCE, capsule_from_registry


REFERENCE = {'path': '/qualified/historical/identity-sut.json', 'sha256': 'a' * 64}


def test_exact_sut_reference_survives_input_validation_capsule_and_replay():
    registry, original, _, _ = capsule_from_registry(1)
    program = model.generate_program(7, writers=1, readers=1)
    program['identity_checks'] = {'initialization': 'fork_before_participant',
                                  'sut_environment': deepcopy(REFERENCE)}
    validation = model.validate_program(program)
    assert validation['status'] == 'valid', validation
    plan = make_topology_plan(program, [{'operator_id': 'action.insert'}], rng_seed=7)
    scenario = Scenario(original.target, 'rmw_cyclonedds_cpp', 'mutated', 0, seed=7, mutation_plan=plan)
    prepared = registry.get_services(scenario.target_id).mutation_provider.prepare_plan(scenario, plan)
    capsule = ReplayCapsule.from_scenario(scenario, source_manifest=SOURCE,
        final_input=plan.final_config, input_layer_receipts=prepared['input_layer_receipts'], origin_domain=80)
    restored = ReplayCapsule.from_dict(capsule.to_dict())
    config = _replay_config(restored, 'historical-identity-replay', 81, SOURCE)
    assert config['topology_program']['identity_checks'] == program['identity_checks']
    assert config['domain_id'] == 81


def test_historical_reference_cannot_be_admitted_as_a_new_sut_candidate():
    from r2f.campaign.topology_candidate_assessment import provider_assessment
    registry, original, _, _ = capsule_from_registry(1)
    program = model.generate_program(7, writers=1, readers=1)
    program['identity_checks'] = {'initialization': 'fork_before_participant',
                                  'sut_environment': deepcopy(REFERENCE)}
    plan = make_topology_plan(program, [{'operator_id': 'action.insert'}], rng_seed=7)
    scenario = Scenario(original.target, 'rmw_cyclonedds_cpp', 'mutated', 0, seed=7, mutation_plan=plan)
    receipt = provider_assessment(scenario, {}, {})
    assert receipt['checks']['not_historical_benchmark'] is False
    assert not receipt['eligible_at_scope']


import json
from pathlib import Path
import pytest


@pytest.mark.parametrize('historical_collision', [False, True])
def test_raw_identity_compares_fork_branches_but_not_across_exec_libraries(tmp_path, historical_collision):
    from test_participant_identity_input import IdentityFixture
    from r2f.runtime.ros2_pair import run_pair
    from r2f.campaign.participant_identity import rebuild_participant_identity
    from r2f.runtime.identity_sut import sha
    registry, original, _, _ = capsule_from_registry(1)
    program = model.generate_program(7, writers=1, readers=1)
    program['identity_checks'] = {'initialization': 'fork_before_participant',
                                  'sut_environment': deepcopy(REFERENCE)}
    plan = make_topology_plan(program, [{'operator_id': 'action.insert'}], rng_seed=7)
    scenario = Scenario(original.target, 'rmw_cyclonedds_cpp', 'mutated', 0, seed=7, mutation_plan=plan)
    prepared = registry.get_services(scenario.target_id).mutation_provider.prepare_plan(scenario, plan)
    capsule = ReplayCapsule.from_scenario(scenario, source_manifest=SOURCE,
        final_input=plan.final_config, input_layer_receipts=prepared['input_layer_receipts'], origin_domain=80)
    config = _replay_config(capsule, 'offline-library-scopes', 80, SOURCE)
    program = config['topology_program']
    runtime = run_pair(config, tmp_path / 'carrier', topology_backend=IdentityFixture())
    events = runtime['events']
    initializations = [e for e in events if e['event'] == 'participant_identity_initialization']
    for event in initializations:
        probe = event['observation']
        probe['contract'] = deepcopy(program['identity_checks'])
        if historical_collision:
            parent, child = probe['processes']
            for pphase, cphase in zip(parent['phases'], child['phases']):
                original = pphase['participants'][0]
                copied = cphase['participants'][0]
                copied['participant_created']['guid'] = original['participant_created']['guid']
                for field in ('participant_gid', 'local_gid', 'entity_identities'):
                    copied['ownership'][field] = deepcopy(original['ownership'][field])
                copied['ownership']['instance_identity']['samples'] = deepcopy(original['ownership']['instance_identity']['samples'])
            for rendezvous, phase in zip(probe['rendezvous'], child['phases']):
                snapshot = deepcopy(phase)
                snapshot.pop('closed_monotonic_ns')
                snapshot.update(cleanup=[], cleanup_complete=False)
                rendezvous['child_phase'] = snapshot
    for event in events:
        if event['event'] != 'participant_ownership_snapshot':
            continue
        init = next(e for e in initializations if e['pid'] == event['pid'])
        iid = init['observation']['processes'][0]['phases'][0]['participants'][0]['ownership']['instance_identity']['samples'][0][0]['instance_id']
        for sample in event['participant_ownership_observation']['instance_identity']['samples']:
            sample[0]['instance_id'] = iid
    path = tmp_path / 'scopes.raw.jsonl'
    path.write_text(''.join(json.dumps(e) + '\n' for e in events))
    result = rebuild_participant_identity([json.loads(line) for line in path.read_text().splitlines()],
        program, config, str(path), sha(path))
    assert result['unknown_reasons'] == [], result
    assert result['status'] == ('conflict' if historical_collision else 'consistent'), result
    assert all(c['first']['subject']['scope'] == c['second']['subject']['scope'] == 'initialization'
               for c in result['conflicts'])
    if historical_collision:
        assert any(c['kind'] == 'iid_collision' and
                   {c[s]['subject']['branch'] for s in ('first', 'second')} == {'parent', 'child'}
                   for c in result['conflicts'])
