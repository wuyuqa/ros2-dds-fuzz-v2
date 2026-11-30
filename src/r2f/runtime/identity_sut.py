"""Exact historical initialization SUTs, separate from the installed ROS stack.

The existing topology worker starts here, observes the selected DDS through
public scalar APIs, then execs its ordinary ROS worker in the same kernel task.
No historical library survives exec. This is an opt-in benchmark, never a new
finding, a replacement runner, or a source of formal execution qualification.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import sys

SCHEMA = 'r2f.identity-sut-environment/v1'
CASE = 'cyclonedds-issue1097'
COMMITS = ('51394dfdf46bef4fa4a12a497ec37d41ff8933da',
           '9c6ec032e8e5b32f945692e091fbeb834a390d77')
# Independently retrieved from the upstream Git commit objects, not manifests.
SOURCE_TREES = dict(zip(COMMITS, ('60715c4c51c30d4549ac6e40b9c55a23736dbf58',
                                 '99c5e58be3b41ae19f4e316d3099a4baa6784e18')))
PROBE = Path(__file__).with_name('identity_sut_probe.c')
ABI = {'entity_size': 4, 'domain_size': 4, 'instance_size': 8,
       'guid_size': 16, 'participant_topic': 2147418113}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_tree_identity(root):
    """Compute Git's tree identity from bytes, executable bits and symlinks."""
    def object_hash(kind, data):
        return hashlib.sha1(kind + b' ' + str(len(data)).encode() + b'\0' + data).digest()

    entries = []
    for path in Path(root).iterdir():
        name = os.fsencode(path.name)
        if path.is_symlink():
            mode, digest, order = b'120000', object_hash(b'blob', os.fsencode(os.readlink(path))), name
        elif path.is_dir():
            mode, digest, order = b'40000', bytes.fromhex(source_tree_identity(path)), name + b'/'
        elif path.is_file():
            mode = b'100755' if path.stat().st_mode & 0o111 else b'100644'
            digest, order = object_hash(b'blob', path.read_bytes()), name
        else:
            raise ValueError('identity_sut_source_file_type_invalid:' + str(path))
        entries.append((order, mode + b' ' + name + b'\0' + digest))
    return object_hash(b'tree', b''.join(row for _, row in sorted(entries))).hex()


def verify_source_commit(source):
    expected = SOURCE_TREES.get(source['commit'])
    if expected is None or source_tree_identity(source['root']) != expected:
        raise ValueError('identity_sut_source_commit_mismatch')
    return expected


def load_environment(reference):
    """Recheck the manifest, source/build inventory and independently built ABI."""
    path = Path(reference['path'])
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != reference['sha256']:
        raise ValueError('identity_sut_manifest_changed')
    value = json.loads(data)
    try:
        files = value['files']
        library, version = Path(value['library']), Path(value['version_header'])
        source, build, probe = value['source'], value['build'], value['abi_probe']
        if (value['schema'] != SCHEMA or value['case_id'] != CASE
                or source['commit'] not in COMMITS
                or source['origin'] != 'https://github.com/eclipse-cyclonedds/cyclonedds'
                or not library.is_absolute() or not version.is_absolute()
                or not isinstance(files, dict) or not files
                or value['library_sha256'] != files[str(library)]
                or build['instrumented'] is not False
                or len(build['commands']) != 3
                or any(row['returncode'] != 0 for row in build['commands'])
                or probe['source_sha256'] != sha(PROBE) or probe['result'] != ABI
                or files[probe['source']] != probe['source_sha256']
                or files[source['archive']] != source['archive_sha256']
                or str(version) not in files or probe['executable'] not in files):
            raise ValueError('identity_sut_environment_incomplete')
        for filename, expected in files.items():
            if not Path(filename).is_absolute() or sha(filename) != expected:
                raise ValueError('identity_sut_dependency_changed:' + filename)
        roots = [Path(source['root']), Path(value['prefix'])]
        for root in roots:
            actual = {str(p) for p in root.rglob('*') if p.is_file()}
            expected = {p for p in files if Path(p).is_relative_to(root)}
            if not actual or actual != expected:
                raise ValueError('identity_sut_inventory_changed:' + str(root))
        verify_source_commit(source)
        if '#define DDS_VERSION "0.9.0"' not in version.read_text():
            raise ValueError('identity_sut_version_changed')
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError('identity_sut_environment_incomplete') from exc
    return value


def load_selected_library(reference):
    from .native_participant import load_library
    environment = load_environment(reference)
    library, provenance = load_library(environment['library'], preload_companions=False)
    mapped = set()
    mappings = []
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) == 6 and '/libddsc.so' in fields[5]:
            mapped.add(fields[5])
            mappings.append({'device': fields[3], 'inode': fields[4], 'offset': fields[2]})
    stat = Path(environment['library']).stat()
    if (mapped != {environment['library']}
            or sum(int(row['offset'], 16) == 0 for row in mappings) != 1
            or any(int(row['inode']) != stat.st_ino
                   or tuple(int(v, 16) for v in row['device'].split(':')) !=
                      (os.major(stat.st_dev), os.minor(stat.st_dev)) for row in mappings)):
        raise ValueError('identity_sut_loaded_library_not_unique_or_bound')
    version = environment['version_header']
    provenance.update(identity_sut_environment=dict(reference), case_id=CASE,
        source_commit=environment['source']['commit'], abi='public_scalar_identity_only',
        abi_probe_sha256=environment['files'][environment['abi_probe']['executable']],
        version_header=version, version_header_sha256=environment['files'][version],
        version_declaration=Path(version).read_text(), loaded_mapping_identity=mappings,
        handoff='execve_same_pid_before_ros_context')
    return library, provenance


def verify_provenance(observed, initialization, reference):
    """No header/ABI or library qualification is borrowed from installed Cyclone."""
    value = load_environment(reference)
    for row in (observed, initialization):
        if (row.get('identity_sut_environment') != reference
                or row.get('library') != value['library']
                or row.get('library_sha256') != value['library_sha256']
                or row.get('source_commit') != value['source']['commit']
                or row.get('abi') != 'public_scalar_identity_only'
                or row.get('abi_probe_sha256') != value['files'][value['abi_probe']['executable']]
                or row.get('version_header') != value['version_header']
                or row.get('version_header_sha256') != value['files'][value['version_header']]
                or row.get('version_declaration') != Path(value['version_header']).read_text()
                or not row.get('loaded_mapping_identity')
                or row.get('handoff') != 'execve_same_pid_before_ros_context'):
            raise ValueError('identity_sut_observation_provenance_mismatch')


def observer(library, provenance):
    """Reuse the existing ownership/IID observer; bind only scalar public APIs.

    This object never calls matched-endpoint structure APIs. Their installed
    endpoint64 ABI qualification remains separate and unchanged.
    """
    from .topology_worker import CycloneMatchedPeerObserver
    from .native_participant import _Guid

    class PublicIdentityObserver(CycloneMatchedPeerObserver):
        def __init__(self):
            self.c, self.Guid, self.lib = ctypes, _Guid, library
            self.provenance = provenance
            entity = ctypes.c_int32
            for name, args in {
                'dds_lookup_participant': [ctypes.c_uint32, ctypes.POINTER(entity), ctypes.c_size_t],
                'dds_get_children': [entity, ctypes.POINTER(entity), ctypes.c_size_t],
                'dds_get_domainid': [entity, ctypes.POINTER(ctypes.c_uint32)],
            }.items():
                function = getattr(library, name)
                function.argtypes, function.restype = args, entity

    return PublicIdentityObserver()


def main():
    """Private process entry selected by the canonical topology worker launcher."""
    from .participant_identity import emit_identity_probe, validate_identity_checks
    from .topology_worker import _monotonic_clock_identity
    config, role = json.loads(sys.argv[1]), sys.argv[2]
    contract = validate_identity_checks({'identity_checks': config['identity_checks']}, config)
    if 'sut_environment' not in contract:
        raise ValueError('identity_sut_worker_requires_exact_environment')
    emit_identity_probe(config, _monotonic_clock_identity())
    # exec preserves PID/start ticks, inherited protocol FDs and process group,
    # while replacing every mapping of the historical DDS before ROS imports.
    del config['identity_checks']
    os.execv(sys.executable, [sys.executable, '-B', '-m', 'r2f.runtime.topology_worker',
                            json.dumps(config, sort_keys=True), role])


if __name__ == '__main__':
    main()
