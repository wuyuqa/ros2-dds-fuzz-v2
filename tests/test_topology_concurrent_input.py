"""Explicit authored concurrency input through the canonical corpus/CLI only."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from r2f.campaign.corpus import Corpus, corpus_from_profile
from r2f.campaign.checkpoint import _identity
from r2f.campaign.identity import source_manifest
from r2f.core import canonical_hash
from r2f.modules.s1 import fuzz_mutators_v2 as v2, topology_model
from r2f.core.mutation_plan import MutationPlan

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / 'config/s1_fuzz/profiles/model-bfs-topology-concurrent-writers.json'


def test_concurrency_is_opt_in_and_default_corpus_identity_is_unchanged():
    legacy = v2.corpus_v2()
    assert canonical_hash(legacy) == 'bc4a1c7a49785bf55dc6e6415a52b5dbdb83c59a4fa070bb5b409a29f6e0a49c'
    assert v2.CONCURRENT_WRITERS_SEED not in {e['seed_id'] for e in legacy['entries']}
    extended = v2.corpus_v2(include_concurrent=True)
    assert [e for e in extended['entries'] if e['seed_id'] != v2.CONCURRENT_WRITERS_SEED] == legacy['entries']
    assert [m for m in extended['manifest'] if m['seed_id'] != v2.CONCURRENT_WRITERS_SEED] == legacy['manifest']
    entry = next(e for e in extended['entries'] if e['seed_id'] == v2.CONCURRENT_WRITERS_SEED)
    assert entry['execution_evidence'] is False and entry['candidate_eligible'] is False
    assert entry['provenance']['derived_from_execution'] is False
    program = entry['document']
    assert topology_model.validate_program(program)['status'] == 'valid'
    pubs = [a for a in program['actions'] if a['params'].get('concurrency_group')]
    assert len(pubs) == 2 and len({a['endpoint_id'] for a in pubs}) == 2
    assert all(a['params']['count'] == 64 and a['params']['interval_sec'] == 0 for a in pubs)
    assert all(a['depends_on'] == ['matched_before_group'] for a in pubs)
    assert all(e['qos']['reliability'] == 'reliable' and e['qos']['depth'] >= 65 for e in program['endpoints'])
    for a in pubs:
        sentinel = next(s for s in program['actions'] if s['action_id'] == 'later_sentinel_' + a['endpoint_id'])
        assert sentinel['params']['start_sequence'] == 64
        assert sentinel['generation'] == a['generation']


def test_explicit_profile_corpus_and_checkpoint_independently_reconstruct_input():
    p = json.loads(PROFILE.read_text())
    assert p['enabled'] is False and p['required_catalog_included'] is False
    corpus = corpus_from_profile(p, cycle_id='topology-authored')
    assert len(corpus.entries) == 1
    assert Corpus.from_dict(json.loads(json.dumps(corpus.to_dict()))).to_dict() == corpus.to_dict()
    identity, seeds, _ = _identity(p, 'topology-authored', source_manifest(ROOT))
    assert seeds.to_dict() == corpus.to_dict()
    assert identity['initial_corpus_sha256'] == canonical_hash(corpus.to_dict())
    entry = next(iter(corpus.entries.values()))
    assert entry['final_config']['topology_program'] == v2.concurrent_writers_program()
    assert entry['planned_only'] is True and entry['execution_admitted'] is False


def test_canonical_cli_plans_concurrency_and_sentinels_without_execution(tmp_path):
    result = subprocess.run([sys.executable, '-B', str(ROOT/'scripts/run_s1.py'),
        '--exploratory-profile', str(PROFILE), '--cycle-id', 'topology-authored',
        '--seed', '5', '--max-inputs', '1', '--output-dir', str(tmp_path/'planned')],
        cwd=ROOT, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stderr
    cycle = json.loads((tmp_path/'planned/cycle.json').read_text())
    assert cycle['abort'] is None and cycle['execute'] is False
    assert cycle['budget']['actual'] == cycle['budget']['attempted'] == 0
    assert len(cycle['rows']) == 1
    row = cycle['rows'][0]
    assert row['execution_stage'] == 'planned' and row['actual_run'] is False
    plan = MutationPlan.from_dict(row['mutation_plan'])
    final = plan.final_config['topology_program']
    assert topology_model.validate_program(final)['status'] == 'valid'
    assert len([a for a in final['actions'] if a['params'].get('concurrency_group')]) == 2
    assert len([a for a in final['actions'] if a['action_id'].startswith('later_sentinel_')]) == 2
    # Two 64-sample bursts plus two final sentinels can share one unread queue.
    readers = [e for e in final['endpoints'] if e['role'] == 'reader']
    assert readers and all(e['qos']['depth'] >= 130 for e in readers)
    assert any(a['action_id'].startswith('snapshot_added') for a in final['actions'])
    capsule = json.loads(Path(row['replay_path']).read_text())
    assert capsule['execution'] is None


def test_authored_concurrency_awaits_identity_bound_delivery_after_both_sentinels():
    """A snapshot ACK must not close an undrained asynchronous reader window."""
    program = v2.concurrent_writers_program()
    actions = program['actions']
    sentinels = [a for a in actions if a['action_id'].startswith('later_sentinel_')]
    waits = [a for a in actions if a['op'] == 'barrier'
             and a['params'].get('condition') == 'delivery_sentinel']
    assert len(waits) == 1
    wait = waits[0]
    assert set(wait['params']['endpoint_ids']) == {e['logical_id'] for e in program['endpoints']}
    assert set(wait['depends_on']) == {a['action_id'] for a in sentinels}
    assert set(wait['params']['publish_action_ids']) == {a['action_id'] for a in sentinels}
    assert 0 < wait['params']['timeout_sec'] <= 10
    assert all(actions.index(a) < actions.index(wait) for a in sentinels)
    assert actions.index(wait) < next(i for i, a in enumerate(actions) if a['action_id'] == 'final')
    assert topology_model.validate_program(program)['status'] == 'valid'


@pytest.mark.parametrize("missing,expected_valid", [(0, True), (64, False)])
def test_authored_concurrency_requires_sentinels_without_requiring_every_sample(tmp_path, missing, expected_valid):
    from r2f.campaign.topology_adapter import TopologyFactProducer
    from r2f.runtime.topology_route import run_topology_route
    from test_topology_delivery_windows import WindowFixture
    from test_topology_no_obligation_facts import config_for

    # The capture gap needs only one writer; do not require an offline
    # concurrency/multipeer proof to exercise the authored completion barrier.
    program = v2.concurrent_writers_program()
    program['endpoints'] = [e for e in program['endpoints'] if e['logical_id'] != 'w1']
    program['actions'] = [a for a in program['actions'] if a['endpoint_id'] != 'w1']
    action_ids = {a['action_id'] for a in program['actions']}
    for action in program['actions']:
        action['depends_on'] = [aid for aid in action['depends_on'] if aid in action_ids]
        action['params'].pop('concurrency_group', None)
        if 'endpoint_ids' in action['params']:
            action['params']['endpoint_ids'] = ['w0', 'r0']
        if 'publish_action_ids' in action['params']:
            action['params']['publish_action_ids'] = ['later_sentinel_w0']
    wait = next(a for a in program['actions'] if a['action_id'] == 'delivered_after_group')
    wait['params']['timeout_sec'] = 0.01
    config = config_for(program)
    runtime = run_topology_route(config, tmp_path, backend=WindowFixture(omit={missing}))
    facts = TopologyFactProducer().produce({
        'events': runtime['events'], 'runtime': runtime, 'config': config})
    assert facts['diagnostic_valid'] is expected_valid, (facts['unknown_reasons'], runtime['unknowns'])
    assert facts['fixture'] is True
    assert facts['execution_evidence'] is False
    assert runtime['real_execution'] is False
