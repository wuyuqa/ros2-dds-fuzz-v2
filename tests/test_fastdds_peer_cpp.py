"""Compile the actual provider against typed doubles, never ROS/DDS or vendor ABI."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from r2f.instrumentation.fastdds_peer.build import build_environment


def test_provider_c_abi_stateful_and_stateless_membership(tmp_path):
    toolchain = os.environ.get('R2F_CPP_TEST_TOOLCHAIN')
    if toolchain:
        compiler = str(Path(toolchain) / 'usr/bin/x86_64-linux-gnu-g++-13')
        environment = build_environment(toolchain)
    else:
        compiler = shutil.which('c++')
        environment = dict(os.environ)
    if not compiler:
        pytest.skip('C++ compiler or explicit R2F_CPP_TEST_TOOLCHAIN required for synthetic ABI check')
    tests = Path(__file__).parent
    include = tmp_path / 'include'
    for relative in (
        'fastdds/dds/publisher/DataWriter.hpp', 'fastdds/dds/subscriber/DataReader.hpp',
        'fastdds/rtps/reader/StatefulReader.h', 'fastdds/rtps/reader/StatelessReader.h',
        'fastdds/rtps/writer/StatefulWriter.h', 'fastdds/rtps/writer/StatelessWriter.h',
        'fastdds/rtps/writer/ReaderProxy.h', 'fastdds/rtps/writer/ReaderLocator.h',
        'fastdds/publisher/DataWriterImpl.hpp', 'fastdds/subscriber/DataReaderImpl.hpp',
        'rtps/reader/WriterProxy.h',
    ):
        header = include / relative
        header.parent.mkdir(parents=True, exist_ok=True)
        header.write_text('#include "native_fastdds_peer_stub.hpp"\n')
    provider = tests.parent / 'src/r2f/instrumentation/fastdds_peer/provider.cpp'
    output = tmp_path / 'peer-abi-test'
    command = [compiler, '-std=c++14', '-Wall', '-Wextra', '-Werror',
               '-I' + str(include), '-I' + str(tests),
               '-DR2F_PROVIDER_SOURCE="' + str(provider) + '"',
               str(tests / 'native_fastdds_peer.cpp'), '-o', str(output)]
    built = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
    assert built.returncode == 0, built.stdout + built.stderr
    result = subprocess.run([str(output)], env=environment, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'synthetic only' in result.stdout
