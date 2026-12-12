"""Explicit, test-local source context for immutable v4/v5 raw consumers.

This never selects runtime code, loads a binary, or grants current-source credit.
Current-source replay rejection is covered in test_fastdds_peer_replay.py.
"""
import hashlib
import json
from pathlib import Path

import pytest

from r2f.instrumentation.fastdds_peer import probe, receipt

PROVIDER_SHA = '7535ca4ce162de88aa01fe0f40e8cc9e505097da6ce2c4d182a2cf38dc445078'
BASIS = 'reliable_stateful_native_predicate_guid_set_under_entity_mutex'


def select_historical_peer_source(monkeypatch, config):
    """Use the real compiled source snapshot; all raw/binary checks stay enabled.

    Call only from an offline raw fixture guarded against native/ROS loading.
    pytest restores the module source context at the end of each test.
    """
    reference = config['fastdds_peer_instrumentation']
    manifest_path = Path(reference['manifest_path'])
    if not manifest_path.is_file():
        pytest.skip('immutable historical peer manifest unavailable')
    raw = manifest_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == reference['manifest_sha256']
    manifest = json.loads(raw)
    assert manifest['provider_source_sha256'] == PROVIDER_SHA
    assert manifest['patch']['abi']['membership_basis'] == BASIS
    snapshot = Path(manifest['attempt']) / 'provider.cpp'
    if not snapshot.is_file():
        pytest.skip('immutable historical compiled provider source unavailable')
    assert hashlib.sha256(snapshot.read_bytes()).hexdigest() == PROVIDER_SHA
    # A history consumer must not make its old manifest qualify as current.
    if probe.file_hash(Path(probe.__file__).with_name('provider.cpp')) != PROVIDER_SHA:
        with pytest.raises(probe.ProbeError, match='provider_source_identity_mismatch'):
            probe.validate_manifest(manifest_path, reference['manifest_sha256'])
    monkeypatch.setattr(probe, '__file__', str(snapshot.with_name('probe.py')))
    monkeypatch.setattr(receipt, '__file__', str(snapshot.with_name('receipt.py')))
    monkeypatch.setattr(receipt, 'MEMBERSHIP_BASIS', BASIS)
