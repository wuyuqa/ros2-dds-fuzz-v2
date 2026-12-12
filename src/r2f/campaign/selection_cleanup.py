"""Immediate supporting cleanup readback for callers of the native S1 CLI.

This module never dispatches a runtime itself, authenticates a boundary, or
qualifies execution/candidates. The caller still owns allocation/source checks,
CLI return-code checks, report audit and raw custody. ``dispatch(cap)`` must run
one native selection (using cumulative caps and checkpoint resume), then return
that selection's cycle.json. Iterate the result in the caller so its own audits
and custody checks also finish before requesting the next selection.
"""
from collections.abc import Callable, Iterator, Sequence
import fcntl
import hashlib
import json
import os
from pathlib import Path


class SelectionCleanupError(RuntimeError):
    """The current selection failed; receipt can be saved without rewriting raw."""

    def __init__(self, receipt):
        self.receipt = receipt
        super().__init__(receipt['reason'])


def _object(value, name):
    if not isinstance(value, dict):
        raise ValueError(name + '_must_be_an_object')
    return value


def released_leases(boundary: dict) -> dict:
    """Check six canonical lease receipts read-only after runtime cleanup.

    Inner acquisition inode/device may be absent in historical v1 receipts;
    live descriptor validation remains the canonical runtime's responsibility.
    This is supporting readback, not a substitute for that validation.
    """
    checks = []
    try:
        boundary = _object(boundary, 'boundary')
        host, inner = boundary['host_leases'], boundary['inner_leases']
        leases = host + inner
        if len(host) != 3 or len(inner) != 3 or len({r['path'] for r in leases}) != 6:
            raise ValueError('six_distinct_host_and_inner_leases_required')
        for lease in leases:
            path = Path(lease['path'])
            original, stat = path.read_bytes(), path.stat()
            check = {'path': str(path), 'payload_sha256': hashlib.sha256(original).hexdigest(),
                     'inode': stat.st_ino, 'device': stat.st_dev,
                     'owner_matches': json.loads(original) == lease['owner'], 'released': False,
                     'acquisition_inode_matches': stat.st_ino == lease.get('inode', stat.st_ino),
                     'acquisition_device_matches': stat.st_dev == lease.get('device', stat.st_dev)}
            with path.open('rb') as handle:
                opened = os.fstat(handle.fileno())
                check['opened_inode_matches'] = (opened.st_ino, opened.st_dev) == (stat.st_ino, stat.st_dev)
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    check['released'] = True
                    fcntl.flock(handle, fcntl.LOCK_UN)
            after = path.stat()
            check['unchanged'] = (original == path.read_bytes()
                                  and (stat.st_ino, stat.st_dev) == (after.st_ino, after.st_dev))
            checks.append(check)
    except (OSError, ValueError, KeyError, TypeError) as error:
        return {'leases': checks, 'confirmed': False, 'reason': 'lease_readback_failed',
                'detail': str(error)}
    required = ('owner_matches', 'released', 'unchanged', 'acquisition_inode_matches',
                'acquisition_device_matches', 'opened_inode_matches')
    return {'leases': checks, 'confirmed': all(all(c[key] is True for key in required) for c in checks)}


def process_cleanup_readback(boundary: dict) -> dict:
    """Read only canonical host PID/start-tick identities, never raw worker PIDs.

    Sampled identities support readback; full subtree proof remains canonical
    PIDFD/PIDNS teardown. Missing/unreadable identity evidence fails closed.
    """
    checks = []
    try:
        boundary = _object(boundary, 'boundary')
        manifest_path = Path(boundary['manifest_path'])
        manifest = _object(json.loads(manifest_path.read_text()), 'manifest')
        identities = {(r['pid'], r['start_ticks']) for r in manifest.get('owned_process_observations', [])}
        events = manifest_path.parent / 'guardian-events.jsonl'
        for line in events.read_text().splitlines():
            row = _object(json.loads(line), 'guardian_event')
            if row.get('event') in ('owned_launcher_started', 'pid1_kernel_bound_before_gate'):
                identities.add((row['host_pid'], row['start_ticks']))
        if len(identities) < 2 or any(type(value) is not int or value <= 0
                                      for identity in identities for value in identity):
            raise ValueError('two_host_process_identities_required')
        for pid, start in sorted(identities):
            try:
                stat = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
                current = int(stat[19])
                check = dict(pid=pid, expected_start_ticks=start, current_start_ticks=current,
                             same_identity_present=current == start, current_state=stat[0])
            except FileNotFoundError:
                check = dict(pid=pid, expected_start_ticks=start, same_identity_present=False)
            checks.append(check)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        return {'checks': checks, 'confirmed': False, 'reason': 'process_readback_failed',
                'detail': str(error)}
    return {'checks': checks, 'confirmed': all(not check['same_identity_present'] for check in checks)}


def _selection_readback(cap, cycle):
    receipt = {'schema': 'r2f.selection-cleanup-readback/v1', 'selection_cap': cap,
               'checks': [], 'confirmed': None, 'status': 'not_run',
               'execution_qualification': False}
    try:
        cycle = _object(cycle, 'cycle')
        rows = cycle['rows']
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError('one_selection_per_dispatch_required')
        for row in rows:
            row = _object(row, 'row')
            if type(row['actual_run']) is not bool:
                raise ValueError('actual_run_must_be_boolean')
            if not row['actual_run']:
                continue
            runtime_path = Path(row['runtime_result_path'])
            runtime = _object(json.loads(runtime_path.read_text()), 'runtime_result')
            boundary = _object(runtime['execution_boundary'], 'boundary')
            cleanup = _object(boundary.get('cleanup', {}), 'cleanup')
            leases, processes = released_leases(boundary), process_cleanup_readback(boundary)
            check = {'cell_id': row['cell_id'], 'runtime_result_path': str(runtime_path),
                     'real_execution_claimed': runtime.get('real_execution') is True,
                     'canonical_cleanup_confirmed': cleanup.get('confirmed') is True,
                     'leases': leases, 'processes': processes}
            check['confirmed'] = (check['real_execution_claimed'] and check['canonical_cleanup_confirmed']
                                  and leases['confirmed'] and processes['confirmed'])
            receipt['checks'].append(check)
            if not check['confirmed']:
                raise ValueError('selection_cleanup_unconfirmed')
        if cycle.get('abort'):
            raise ValueError('selection_aborted')
    except (OSError, ValueError, KeyError, TypeError) as error:
        receipt.update(confirmed=False, status='failed', reason=str(error))
        raise SelectionCleanupError(receipt) from error
    if receipt['checks']:
        receipt.update(confirmed=True, status='confirmed')
    return receipt


def verified_selections(selection_caps: Sequence[int], *, dispatch: Callable[[int], dict]) -> Iterator[dict]:
    """Yield each cycle only after strict readback; a failure prevents next dispatch.

    No evidence is rewritten. On failure save ``SelectionCleanupError.receipt``
    beside the failed selection. Non-executed rows need no runtime readback and
    retain ``confirmed=None``; they never acquire execution qualification.
    """
    if (not isinstance(selection_caps, Sequence)
            or any(type(cap) is not int or cap <= 0 for cap in selection_caps)
            or any(left >= right for left, right in zip(selection_caps, selection_caps[1:]))):
        raise ValueError('selection caps must be strictly increasing positive integers')
    for cap in tuple(selection_caps):
        cycle = dispatch(cap)
        yield {'selection_cap': cap, 'cycle': cycle, 'cleanup': _selection_readback(cap, cycle)}
