"""Raw-bound relation responses at snapshots, never causal changes or verdicts."""
from .endpoint_incarnation import endpoint_identity_at
from .topology_worker import TopologyBackendError


def read_relation_pair_effect(events, writer_id, reader_id):
    """Rebuild canonical pair facts; projected pair.status is never evidence.

    Every coexisting generation pair needs a complete observation. Absence is
    confined to those snapshots, with no persistent nonmatch/delivery claim.
    The enclosing route alone owns execution and mutation-receipt qualification.
    """
    from .topology_pair import _delivery_snapshot_chain, pair_graph_facts

    result = {'status': 'unknown', 'pair_response_observed': False,
              'source': 'raw_canonical_direct_pair_snapshots', 'snapshots': [],
              'raw_refs': [], 'reasons': [], 'causal_change_proven': False,
              'limitations': ['snapshot_scope_only_not_continuous_match_or_delivery_ack',
                              'finite_snapshot_absence_not_persistent_nonmatch',
                              'no_executed_before_baseline_or_causal_change_proof']}
    if any(e.get('event_index') != i for i, e in enumerate(events)):
        result['reasons'].append('relation_raw_event_index_mismatch')
        return result
    lifetimes = {writer_id: [], reader_id: []}
    for e in events:
        if e.get('event') != 'endpoint_created' or e.get('logical_id') not in lifetimes:
            continue
        ends = [r['event_index'] for r in events[e['event_index'] + 1:]
                if r.get('event') in {'endpoint_destroyed', 'topology_endpoint_destroyed',
                                      'worker_exit', 'topology_worker_exit'}
                and r.get('logical_id') == e['logical_id']
                and r.get('generation') == e.get('generation')]
        lifetimes[e['logical_id']].append((e, min(ends, default=len(events))))
    expected = {(w.get('generation'), r.get('generation'))
                for w, writer_end in lifetimes[writer_id] for r, reader_end in lifetimes[reader_id]
                if max(w['event_index'], r['event_index']) < min(writer_end, reader_end)}
    if not expected:
        result['reasons'].append('relation_pair_no_coexisting_generations')
        return result
    covered = set()
    previous_observation = -1
    for observation in events:
        if observation.get('event') != 'topology_pair_observation':
            continue
        index = observation['event_index']
        window_start = previous_observation + 1
        window_start_ns = (events[previous_observation].get('monotonic_ns')
                           if previous_observation >= 0 else 0)
        previous_observation = index
        live = [[e for e, end in lifetimes[eid] if e['event_index'] < index < end]
                for eid in (writer_id, reader_id)]
        if not all(live):
            continue
        proof = {'observation_ref': index, 'status': 'unknown', 'reasons': [], 'raw_refs': [index]}
        result['snapshots'].append(proof)
        try:
            if any(len(rows) != 1 for rows in live):
                raise ValueError('relation_pair_live_generation_ambiguous')
            tokens = [endpoint_identity_at(events, rows[0], before_index=index) for rows in live]
            pointers = [p for p in observation.get('pairs', [])
                        if p.get('writer') == writer_id and p.get('reader') == reader_id]
            if len(pointers) != 1:
                raise ValueError('relation_pair_observation_missing_or_duplicate')
            pointer = pointers[0]
            snapshots = []
            for role, token in zip(('writer', 'reader'), tokens):
                if (pointer.get(role + '_generation') != token.get('generation')
                        or pointer.get(role + '_gid') != token.get('endpoint_gid')):
                    raise ValueError('relation_pair_observation_generation_or_gid_mismatch')
                chain = _delivery_snapshot_chain(token, pointer.get(role + '_match_command_id'),
                                                  events, after_index=window_start, before_index=index)
                for key in ('run_id', 'domain_id', 'monotonic_clock_identity'):
                    if token.get(key) is None or any(row.get(key) != token[key]
                                                   for row in [observation, *chain]):
                        raise ValueError('relation_pair_snapshot_binding_mismatch:' + key)
                if (chain[0]['event_index'] <= max(t['identity_valid_after_ref'] for t in tokens)
                        or chain[0]['monotonic_ns'] < max(t['identity_valid_after_ns'] for t in tokens)
                        or type(window_start_ns) is not int
                        or chain[0]['monotonic_ns'] < window_start_ns
                        or type(observation.get('monotonic_ns')) is not int
                        or chain[-1]['monotonic_ns'] > observation['monotonic_ns']):
                    raise ValueError('relation_pair_snapshot_outside_observation_window')
                proof['raw_refs'].extend([token['event_index'], *[e['event_index'] for e in chain]])
                snapshots.append({'complete': True, 'command_id': chain[0]['command_id'],
                                  'match_snapshot': chain[1], 'graph_snapshot': chain[2]})
            fact = pair_graph_facts(*tokens, *snapshots, real_ros=False,
                                    snapshot_command_id=observation.get('snapshot_command_id'),
                                    raw_events=events, before_index=index)
            # No aggregate/unique-pair fallback: this consumer requires direct
            # membership/absence on both ends and the canonical raw chain.
            if (fact.get('identity_basis') != 'direct_bidirectional_matched_peer_api'
                    or fact['status'] not in {'matched', 'unmatched'}):
                raise ValueError('relation_pair_direct_proof_incomplete:' + ','.join(fact['reasons']))
            proof.update(status=fact['status'], fact=fact,
                         writer_generation=tokens[0]['generation'], reader_generation=tokens[1]['generation'])
            covered.add((tokens[0]['generation'], tokens[1]['generation']))
        except (ValueError, TypeError, KeyError, AttributeError, TopologyBackendError) as exc:
            proof['reasons'].append(str(exc))
            result['reasons'].append(str(exc))
        result['raw_refs'].extend(proof['raw_refs'])
    missing = sorted(expected - covered)
    result['unobserved_generation_pairs'] = [list(pair) for pair in missing]
    if missing:
        result['reasons'].append('relation_pair_generation_snapshot_missing')
    if not result['reasons'] and result['snapshots']:
        statuses = {p['status'] for p in result['snapshots']}
        result.update(status=next(iter(statuses)) if len(statuses) == 1 else 'observed_state_changes',
                      pair_response_observed=True)
    result['raw_refs'] = sorted(set(result['raw_refs']))
    return result
