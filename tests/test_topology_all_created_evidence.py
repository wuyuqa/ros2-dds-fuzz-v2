"""Offline public-route regression for real all-created barrier evidence gaps."""
from r2f.campaign.topology_adapter import TopologyFactProducer
from r2f.modules.s1 import topology_model
from r2f.runtime.topology_route import run_topology_route
from r2f.runtime.topology_worker import OfflineTopologyBackend
from test_topology_no_obligation_facts import config_for


def test_all_created_barrier_persists_worker_snapshot_ack_inside_action(tmp_path):
    program = topology_model.generate_program(7, writers=1, readers=1)
    program['actions'] = [action for action in program['actions']
                          if action['op'] == 'create']
    program['actions'].append({
        'action_id': 'all_created', 'op': 'barrier', 'endpoint_id': None,
        'generation': None, 'depends_on': [],
        'params': {'condition': 'all_created', 'timeout_sec': 1.0,
                   'endpoint_ids': ['w0', 'r0']}})
    config = config_for(program)
    runtime = run_topology_route(config, tmp_path, backend=OfflineTopologyBackend())
    events = runtime['events']
    begin = next(event for event in events
                 if event['event'] == 'topology_action_begin'
                 and event['action']['action_id'] == 'all_created')
    done = next(event for event in events
                if event['event'] == 'topology_action_done'
                and event['action']['action_id'] == 'all_created')
    inside = [event for event in events
              if begin['event_index'] < event['event_index'] < done['event_index']]
    assert {event['logical_id'] for event in inside
            if event['event'] == 'command_done'} == {'w0', 'r0'}
    facts = TopologyFactProducer().produce({
        'events': events, 'runtime': runtime, 'config': config})
    assert facts['diagnostic_valid'] is True, facts['unknown_reasons']
    assert facts['fixture'] is True
    assert facts['execution_evidence'] is False
    assert runtime['real_execution'] is False
