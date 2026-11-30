"""Manifest file I/O only; fixture libraries are never loaded or executed."""
import json
from pathlib import Path

import pytest

from r2f.runtime.identity_sut import ABI, CASE, COMMITS, PROBE, SCHEMA, load_environment, sha, verify_provenance


def environment(tmp_path, monkeypatch):
    source, prefix, build = [tmp_path / name for name in ('source', 'prefix', 'build')]
    for path in (source, prefix, build):
        path.mkdir()
    library, version = prefix / 'libddsc.so', prefix / 'version.h'
    library.write_bytes(b'OFFLINE fixture; not an ELF library')
    version.write_text('#define DDS_VERSION "0.9.0"\n')
    (source / 'iid.c').write_text('/* OFFLINE source fixture */\n')
    from r2f.runtime.identity_sut import SOURCE_TREES, source_tree_identity
    monkeypatch.setitem(SOURCE_TREES, COMMITS[0], source_tree_identity(source))
    archive = tmp_path / 'source.tar.gz'
    archive.write_bytes(b'OFFLINE archive identity fixture')
    probe_source, probe_binary = build / 'probe.c', build / 'probe'
    probe_source.write_bytes(PROBE.read_bytes())
    probe_binary.write_bytes(b'OFFLINE executable identity fixture')
    value = {'schema': SCHEMA, 'case_id': CASE, 'prefix': str(prefix),
        'source': {'root': str(source), 'commit': COMMITS[0],
            'origin': 'https://github.com/eclipse-cyclonedds/cyclonedds',
            'archive': str(archive), 'archive_sha256': sha(archive)},
        'build': {'instrumented': False, 'commands': [{'returncode': 0}] * 3},
        'library': str(library), 'library_sha256': sha(library), 'version_header': str(version),
        'abi_probe': {'source': str(probe_source), 'source_sha256': sha(PROBE),
                      'executable': str(probe_binary), 'result': ABI},
        'files': {str(p): sha(p) for root in (source, prefix, build) for p in root.iterdir()}}
    value['files'][str(archive)] = sha(archive)
    manifest = tmp_path / 'manifest.json'
    manifest.write_text(json.dumps(value))
    return {'path': str(manifest), 'sha256': sha(manifest)}, value


def test_manifest_checks_bytes_and_inventory_before_any_native_load(tmp_path, monkeypatch):
    ref, value = environment(tmp_path, monkeypatch)
    assert load_environment(ref) == value
    extra = Path(value['prefix']) / 'unrecorded.so'
    extra.write_bytes(b'unrecorded')
    with pytest.raises(ValueError, match='inventory_changed'):
        load_environment(ref)
    extra.unlink()
    Path(value['library']).write_bytes(b'changed since qualification')
    with pytest.raises(ValueError, match='dependency_changed'):
        load_environment(ref)


def test_manifest_self_hash_and_abi_source_are_required(tmp_path, monkeypatch):
    ref, value = environment(tmp_path, monkeypatch)
    path = Path(ref['path'])
    path.write_text(path.read_text() + ' ')
    with pytest.raises(ValueError, match='manifest_changed'):
        load_environment(ref)
    value['abi_probe']['source_sha256'] = '0' * 64
    path.write_text(json.dumps(value))
    ref['sha256'] = sha(path)
    with pytest.raises(ValueError, match='environment_incomplete'):
        load_environment(ref)


def test_provenance_cannot_borrow_another_source_or_installed_library(tmp_path, monkeypatch):
    ref, value = environment(tmp_path, monkeypatch)
    row = {'identity_sut_environment': ref, 'library': value['library'],
        'library_sha256': value['library_sha256'], 'source_commit': value['source']['commit'],
        'abi': 'public_scalar_identity_only', 'version_header': value['version_header'],
        'version_header_sha256': value['files'][value['version_header']],
        'version_declaration': Path(value['version_header']).read_text(),
        'abi_probe_sha256': value['files'][value['abi_probe']['executable']],
        'loaded_mapping_identity': [{'device': '00:00', 'inode': 'fixture'}],
        'handoff': 'execve_same_pid_before_ros_context'}
    verify_provenance(row, row, ref)
    for field, other in [('source_commit', COMMITS[1]), ('library_sha256', '0' * 64),
                         ('identity_sut_environment', {'path': ref['path'], 'sha256': '0' * 64})]:
        with pytest.raises(ValueError, match='provenance_mismatch'):
            verify_provenance({**row, field: other}, row, ref)


def test_manifest_cannot_relabel_source_archive_and_binary_as_other_commit(tmp_path, monkeypatch):
    ref, value = environment(tmp_path, monkeypatch)
    value['source']['commit'] = COMMITS[1]
    path = Path(ref['path'])
    path.write_text(json.dumps(value))
    ref['sha256'] = sha(path)
    with pytest.raises(ValueError, match='source_commit_mismatch'):
        load_environment(ref)


def test_source_commit_binding_survives_rewritten_manifest_file_hashes(tmp_path, monkeypatch):
    ref, value = environment(tmp_path, monkeypatch)
    source = Path(value['source']['root']) / 'iid.c'
    source.write_text('/* wrong source, internally consistent manifest */\n')
    value['files'][str(source)] = sha(source)
    path = Path(ref['path'])
    path.write_text(json.dumps(value))
    ref['sha256'] = sha(path)
    with pytest.raises(ValueError, match='source_commit_mismatch'):
        load_environment(ref)
