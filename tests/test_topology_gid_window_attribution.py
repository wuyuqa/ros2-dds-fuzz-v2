"""Offline raw contract: direct GIDs disambiguate samples, not match membership."""
import json

import pytest

from r2f.modules.s1 import topology_model as model
from r2f.runtime.topology_pair import run_topology


@pytest.mark.parametrize('gid_available,omit', [(True, ()), (False, ()), (True, (1,))])
def test_multiwriter_samples_keep_gid_attribution_without_promoting_pair_match(tmp_path, gid_available, omit):
    program = model.generate_program(7, writers=2, readers=1)
    from test_topology_delivery_windows import WindowFixture
    backend = WindowFixture(publisher_gid_available=gid_available, omit=omit)
    result = run_topology(program, {'run_id': 'offline-gid-attribution', 'domain_id': 173},
                          tmp_path, backend=backend)
    rows = [json.loads(line) for line in (tmp_path / 'raw.jsonl').read_text().splitlines()]
    closes = [row for row in rows if row['event'] == 'topology_delivery_window_closed']
    assert len(closes) == 2
    assert {row['writer']: row['expected_sequences'] for row in closes} == {
        'w0': [0, 1, 2], 'w1': [0]}
    assert all(not row['window_complete'] for row in closes)
    assert all('snapshot_scope_pair_not_matched' in row['reasons'] for row in closes)
    if gid_available:
        assert {row['writer']: row['received_sequences'] for row in closes} == {
            'w0': [0, 2] if omit else [0, 1, 2], 'w1': [0]}
        assert all('active_writer_generation_not_raw_unique' not in row['reasons']
                   and 'receive_active_writer_generation_not_raw_unique' not in row['reasons'] for row in closes)
    else:
        assert all(not row['received_sequences'] for row in closes)
    assert not result['candidate_eligible']
