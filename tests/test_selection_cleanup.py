"""Synthetic non-DDS cycles exercise real leases and host process identities."""
import json
from pathlib import Path
import subprocess
import sys

import pytest

from r2f.campaign.selection_cleanup import released_leases, verified_selections
from r2f.runtime.domains import LeaseSet
from r2f.runtime.execution_boundary import _HostLeases, _identity


@pytest.fixture
def exited_children():
    children = [subprocess.Popen([sys.executable, '-c', 'import sys; sys.stdin.read()'],
                                 stdin=subprocess.PIPE) for _ in range(2)]
    try:
        identities = []
        for child in children:
            stat = Path(f'/proc/{child.pid}/stat').read_text().rsplit(')', 1)[1].split()
            identities.append({'pid': child.pid, 'start_ticks': int(stat[19])})
        for child in children:
            child.communicate(timeout=10)
        yield identities
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=10)


def selection_dispatch(root, identities):
    """The callback is the external native-CLI seam; this control creates no DDS."""
    def dispatch(cap):
        output = root / f'selection-{cap}'
        output.mkdir()
        with _HostLeases(root / 'host', output / 'host-state', 'same-campaign', 215,
                         identity=_identity(), boundary_id=f'nodds-{cap}') as host:
            with LeaseSet(output / 'inner', output / 'inner-state', 'same-campaign', 215) as inner:
                boundary = {'host_leases': host.receipts, 'inner_leases': inner.receipts,
                            'manifest_path': str(output / 'manifest.json'),
                            'cleanup': {'confirmed': True}}
        (output / 'manifest.json').write_text(json.dumps({
            'owned_process_observations': identities}))
        (output / 'guardian-events.jsonl').write_text('')
        runtime_path = output / 'runtime_result.json'
        # These are synthetic claims, never execution/candidate qualification.
        runtime_path.write_text(json.dumps({'real_execution': True, 'execution_boundary': boundary}))
        return {'rows': [{'cell_id': f'nodds-{cap}', 'actual_run': True,
                          'candidate_eligible': False, 'evidence_origin': 'synthetic_control',
                          'runtime_result_path': str(runtime_path)}]}
    return dispatch


def test_shared_leases_are_verified_before_another_selection_replaces_the_owner(tmp_path, exited_children):
    dispatch = selection_dispatch(tmp_path, exited_children)
    steps = list(verified_selections([1, 2], dispatch=dispatch))

    assert [step['cleanup']['confirmed'] for step in steps] == [True, True]
    first_runtime = json.loads((tmp_path / 'selection-1/runtime_result.json').read_text())
    assert released_leases(first_runtime['execution_boundary'])['confirmed'] is False


def test_failed_readback_keeps_receipt_and_prevents_the_next_selection(tmp_path, exited_children):
    from r2f.campaign.selection_cleanup import SelectionCleanupError

    dispatch = selection_dispatch(tmp_path, exited_children)

    def damaged_dispatch(cap):
        cycle = dispatch(cap)
        runtime = json.loads(Path(cycle['rows'][0]['runtime_result_path']).read_text())
        lease_path = Path(runtime['execution_boundary']['host_leases'][0]['path'])
        lease_path.write_text(json.dumps({'owner': 'replaced'}))
        return cycle

    with pytest.raises(SelectionCleanupError) as failed:
        list(verified_selections([1, 2], dispatch=damaged_dispatch))

    receipt = failed.value.receipt
    assert receipt['confirmed'] is False
    assert receipt['checks'][0]['leases']['leases'][0]['owner_matches'] is False
    assert not (tmp_path / 'selection-2').exists()
    assert json.loads(json.dumps(receipt)) == receipt


@pytest.mark.parametrize('damaged', ['boundary', 'cleanup', 'manifest', 'guardian_event'])
def test_malformed_readback_stops_with_a_saveable_failure_receipt(tmp_path, exited_children, damaged):
    from r2f.campaign.selection_cleanup import SelectionCleanupError

    dispatch = selection_dispatch(tmp_path, exited_children)

    def malformed_dispatch(cap):
        cycle = dispatch(cap)
        runtime_path = Path(cycle['rows'][0]['runtime_result_path'])
        runtime = json.loads(runtime_path.read_text())
        boundary = runtime['execution_boundary']
        if damaged == 'boundary':
            runtime['execution_boundary'] = []
        elif damaged == 'cleanup':
            boundary['cleanup'] = []
        elif damaged == 'manifest':
            Path(boundary['manifest_path']).write_text('[]')
        else:
            Path(boundary['manifest_path']).with_name('guardian-events.jsonl').write_text('[]\n')
        runtime_path.write_text(json.dumps(runtime))
        return cycle

    with pytest.raises(SelectionCleanupError) as failed:
        list(verified_selections([1, 2], dispatch=malformed_dispatch))

    assert failed.value.receipt['status'] == 'failed'
    assert not (tmp_path / 'selection-2').exists()


@pytest.mark.parametrize('caps', [[1, 1], [2, 1], [0], [True], ['1']])
def test_invalid_cumulative_caps_are_rejected_before_any_dispatch(tmp_path, exited_children, caps):
    with pytest.raises(ValueError, match='strictly increasing positive integers'):
        list(verified_selections(caps, dispatch=selection_dispatch(tmp_path, exited_children)))

    assert list(tmp_path.iterdir()) == []


def test_a_still_held_lease_stops_next_dispatch_without_changing_owner_bytes(tmp_path, exited_children):
    import fcntl
    from contextlib import ExitStack
    from r2f.campaign.selection_cleanup import SelectionCleanupError

    dispatch = selection_dispatch(tmp_path, exited_children)
    originals = {}
    with ExitStack() as held:
        def locked_dispatch(cap):
            cycle = dispatch(cap)
            runtime = json.loads(Path(cycle['rows'][0]['runtime_result_path']).read_text())
            path = Path(runtime['execution_boundary']['host_leases'][0]['path'])
            originals[path] = (path.read_bytes(), path.stat().st_ino)
            handle = held.enter_context(path.open('rb'))
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return cycle

        with pytest.raises(SelectionCleanupError) as failed:
            list(verified_selections([1, 2], dispatch=locked_dispatch))
        assert failed.value.receipt['checks'][0]['leases']['leases'][0]['released'] is False
        assert all((p.read_bytes(), p.stat().st_ino) == before for p, before in originals.items())
        assert not (tmp_path / 'selection-2').exists()


def test_a_live_host_identity_stops_next_dispatch(tmp_path, exited_children):
    from r2f.campaign.selection_cleanup import SelectionCleanupError

    dispatch = selection_dispatch(tmp_path, exited_children)
    live = _identity()

    def live_dispatch(cap):
        cycle = dispatch(cap)
        runtime = json.loads(Path(cycle['rows'][0]['runtime_result_path']).read_text())
        path = Path(runtime['execution_boundary']['manifest_path'])
        path.write_text(json.dumps({'owned_process_observations': exited_children + [
            {'pid': live['pid'], 'start_ticks': live['start_ticks']}]}))
        return cycle

    with pytest.raises(SelectionCleanupError) as failed:
        list(verified_selections([1, 2], dispatch=live_dispatch))
    checks = failed.value.receipt['checks'][0]['processes']['checks']
    assert any(c['pid'] == live['pid'] and c['same_identity_present'] for c in checks)
    assert not (tmp_path / 'selection-2').exists()


@pytest.mark.parametrize('missing', ['manifest.json', 'guardian-events.jsonl'])
def test_missing_process_evidence_stops_next_dispatch(tmp_path, exited_children, missing):
    from r2f.campaign.selection_cleanup import SelectionCleanupError

    dispatch = selection_dispatch(tmp_path, exited_children)

    def missing_dispatch(cap):
        cycle = dispatch(cap)
        (tmp_path / f'selection-{cap}' / missing).unlink()
        return cycle

    with pytest.raises(SelectionCleanupError) as failed:
        list(verified_selections([1, 2], dispatch=missing_dispatch))
    assert failed.value.receipt['checks'][0]['processes']['confirmed'] is False
    assert not (tmp_path / 'selection-2').exists()


@pytest.mark.parametrize('claim', ['real_execution', 'canonical_cleanup', 'cycle_abort'])
def test_failed_runtime_claim_or_aborted_cycle_stops_next_dispatch(tmp_path, exited_children, claim):
    from r2f.campaign.selection_cleanup import SelectionCleanupError

    dispatch = selection_dispatch(tmp_path, exited_children)

    def failed_dispatch(cap):
        cycle = dispatch(cap)
        path = Path(cycle['rows'][0]['runtime_result_path'])
        runtime = json.loads(path.read_text())
        if claim == 'real_execution':
            runtime['real_execution'] = False
        elif claim == 'canonical_cleanup':
            runtime['execution_boundary']['cleanup']['confirmed'] = False
        else:
            cycle['abort'] = {'reason_code': 'control_failure'}
        path.write_text(json.dumps(runtime))
        return cycle

    with pytest.raises(SelectionCleanupError):
        list(verified_selections([1, 2], dispatch=failed_dispatch))
    assert not (tmp_path / 'selection-2').exists()


def test_guard_only_rows_keep_nonexecution_status_without_a_runtime_readback():
    cycle = {'rows': [{'cell_id': 'guard', 'actual_run': False,
                       'generation_status': 'rejected', 'candidate_eligible': False}]}
    step = next(verified_selections([1], dispatch=lambda cap: cycle))

    assert step['cycle'] is cycle
    assert step['cleanup']['checks'] == []
    assert step['cleanup']['confirmed'] is None
    assert step['cleanup']['status'] == 'not_run'
    assert step['cleanup']['execution_qualification'] is False


def test_caller_audit_failure_after_readback_also_prevents_next_dispatch(tmp_path, exited_children):
    dispatch = selection_dispatch(tmp_path, exited_children)
    with pytest.raises(RuntimeError, match='caller_report_audit_failed'):
        for step in verified_selections([1, 2], dispatch=dispatch):
            assert step['cleanup']['confirmed'] is True
            raise RuntimeError('caller_report_audit_failed')
    assert not (tmp_path / 'selection-2').exists()


def test_only_canonical_host_identities_are_checked_not_raw_namespace_pids(tmp_path, exited_children):
    from r2f.campaign.selection_cleanup import process_cleanup_readback

    dispatch = selection_dispatch(tmp_path, exited_children)
    cycle = dispatch(1)
    runtime = json.loads(Path(cycle['rows'][0]['runtime_result_path']).read_text())
    boundary = runtime['execution_boundary']
    boundary['worker_bindings'] = [{'pid': _identity()['pid']}]
    manifest = Path(boundary['manifest_path'])
    manifest.write_text(json.dumps({'owned_process_observations': []}))
    events = [dict(event=event, host_pid=identity['pid'], start_ticks=identity['start_ticks'])
              for event, identity in zip(('owned_launcher_started', 'pid1_kernel_bound_before_gate'),
                                         exited_children)]
    manifest.with_name('guardian-events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events))

    result = process_cleanup_readback(boundary)
    assert result['confirmed'] is True
    assert {c['pid'] for c in result['checks']} == {p['pid'] for p in exited_children}


def test_native_cli_planning_resume_works_without_old_result_directory_helpers(tmp_path):
    import hashlib

    root = Path(__file__).resolve().parents[1]
    profile = root / 'config/s1_fuzz/profiles/model-bfs-topology-runtime-smoke.json'
    previous = None
    originals = {}

    def native_dispatch(cap):
        nonlocal previous
        assert all(hashlib.sha256(p.read_bytes()).hexdigest() == sha for p, sha in originals.items())
        output = tmp_path / f'selection-{cap}'
        command = [sys.executable, str(root / 'scripts/run_s1.py'), '--output-dir', str(output),
                   '--exploratory-profile', str(profile), '--cycle-id', 'topology-authored',
                   '--scheduler-policy', 'bfs', '--seed', '23', '--max-inputs', str(cap)]
        if previous is not None:
            command += ['--resume-from', str(previous)]
        subprocess.run(command, cwd=root, check=True, capture_output=True, text=True, timeout=30)
        assert all(hashlib.sha256(p.read_bytes()).hexdigest() == sha for p, sha in originals.items())
        originals.update({p: hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in output.rglob('*') if p.is_file()})
        previous = output
        return json.loads((output / 'cycle.json').read_text())

    steps = list(verified_selections([1, 2], dispatch=native_dispatch))
    assert [step['cleanup']['status'] for step in steps] == ['not_run', 'not_run']
    assert all(step['cycle']['execute'] is False for step in steps)
    assert steps[-1]['cycle']['budget']['selected'] == 2
