#!/usr/bin/env python3
"""Hash exact, independently built #1097 source/binaries; create no DDS entity."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from r2f.runtime.identity_sut import ABI, CASE, COMMITS, PROBE, SCHEMA, load_environment, sha, verify_source_commit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'archive', 'prefix', 'build-record', 'compiler', 'output-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--commit', choices=COMMITS, required=True)
    args = parser.parse_args()
    source, archive, prefix, record, compiler, out = [p.resolve() for p in
        (args.source, args.archive, args.prefix, args.build_record, args.compiler, args.output_dir)]
    out.mkdir(parents=True, exist_ok=False)
    tree = verify_source_commit({'root': str(source), 'commit': args.commit})
    # The extracted source must still equal the official pinned-commit archive.
    archive_files = set()
    with tarfile.open(archive) as tar:
        for member in tar:
            if not member.isfile():
                continue
            relative = Path(*Path(member.name).parts[1:])
            if relative.is_absolute() or '..' in relative.parts:
                raise ValueError('identity_sut_archive_path_invalid')
            path = source / relative
            archive_files.add(path)
            if path.read_bytes() != tar.extractfile(member).read():
                raise ValueError('identity_sut_source_archive_mismatch:' + str(relative))
    if archive_files != {p for p in source.rglob('*') if p.is_file()}:
        raise ValueError('identity_sut_source_inventory_mismatch')
    build = json.loads(record.read_text())
    if (build['commit'] != args.commit or Path(build['source']) != source
            or Path(build['prefix']) != prefix or not build['built']
            or build['instrumented'] is not False):
        raise ValueError('identity_sut_build_record_mismatch')
    copied_probe = out / PROBE.name
    shutil.copyfile(PROBE, copied_probe)
    executable = out / 'identity-scalar-abi'
    library = (prefix / 'lib/libddsc.so').resolve(strict=True)
    command = [str(compiler), '-std=c11', '-Wall', '-Werror', '-Wextra',
               '-I' + str(prefix / 'include'), str(copied_probe), str(library),
               '-Wl,-rpath,' + str(library.parent), '-o', str(executable)]
    compiled = subprocess.run(command, capture_output=True, text=True)
    (out / 'compile.stdout').write_text(compiled.stdout)
    (out / 'compile.stderr').write_text(compiled.stderr)
    compiled.check_returncode()
    # This executable prints public C sizes/constants; it creates no participant.
    probe = subprocess.run([str(executable)], capture_output=True, text=True, timeout=10, check=True)
    (out / 'abi.stdout').write_text(probe.stdout)
    (out / 'abi.stderr').write_text(probe.stderr)
    result = json.loads(probe.stdout)
    if result != ABI:
        raise ValueError('identity_sut_public_scalar_abi_mismatch')
    files = {str(p): sha(p) for root in (source, prefix, out) for p in root.rglob('*') if p.is_file()}
    for p in [archive, record, compiler, compiler.resolve(), PROBE]:
        files[str(p)] = sha(p)
    for row in build['commands']:
        if sha(row['log']) != row['sha256']:
            raise ValueError('identity_sut_build_log_changed')
        files[row['log']] = row['sha256']
    value = {'schema': SCHEMA, 'case_id': CASE, 'prefix': str(prefix),
        'source': {'root': str(source), 'commit': args.commit, 'git_tree': tree,
            'origin': 'https://github.com/eclipse-cyclonedds/cyclonedds',
            'archive': str(archive), 'archive_sha256': sha(archive)},
        'build': {**build, 'record': str(record), 'record_sha256': sha(record)},
        'library': str(library), 'library_sha256': sha(library),
        'version_header': str(prefix / 'include/dds/version.h'),
        'abi_probe': {'source': str(copied_probe), 'source_sha256': sha(copied_probe),
            'executable': str(executable), 'argv': command, 'result': result,
            'compiler': str(compiler), 'compiler_sha256': sha(compiler)},
        'files': files, 'execution_evidence': False, 'candidate_eligible': False,
        'source_binary_equivalence': 'separate_source_build_binary_identities_not_reproducible_build_proof'}
    path = out / 'identity-sut.json'
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    reference = {'path': str(path), 'sha256': sha(path)}
    load_environment(reference)
    print(json.dumps(reference, sort_keys=True))


if __name__ == '__main__':
    main()
