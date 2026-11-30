"""The authored matched-barrier seed must permit endpoint matches."""
from r2f.modules.s1.fuzz_mutators_v2 import corpus_v2
from r2f.modules.s1.topology_model import predict_graph, validate_program


def test_complex_action_seed_can_satisfy_its_matched_barrier():
    entry = next(entry for entry in corpus_v2()['entries']
                 if entry['seed_id'] == 'topology.complex_actions')
    program = entry['document']
    assert entry['expected_disposition'] == 'expect_pass'
    assert validate_program(program)['status'] == 'valid'
    assert any(action['op'] == 'barrier'
               and action['params']['condition'] == 'matched'
               for action in program['actions'])
    graph = predict_graph(program)
    assert {(pair['writer_id'], pair['reader_id']) for pair in graph['allowed']} == {
        ('w0', 'r0'), ('w0', 'r1'), ('w1', 'r0'), ('w1', 'r1')}
    assert graph['forbidden'] == []
    assert graph['unknown'] == []
