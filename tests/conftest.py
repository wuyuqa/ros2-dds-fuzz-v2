"""Pytest tiering for r2f: isolate fast module tests (s1_fast, s5) from legacy_audit."""
from __future__ import annotations

from pathlib import Path
import pytest

_FAST_FILES_BY_MARKER = {
    "s1_fast": {"test_s1_cft_boundary_and_crash.py"},
    "s5": {"test_s5_wire_cdr.py"},
}


def pytest_ignore_collect(collection_path: Path, config):
    markexpr = (config.option.markexpr or "").strip()
    if not markexpr or "legacy_audit" in markexpr or "not " in markexpr:
        return None
    tokens = {t.strip("()") for t in markexpr.replace(" or ", " ").replace(" and ", " ").split()}
    if tokens and tokens <= set(_FAST_FILES_BY_MARKER):
        allowed = set().union(*(_FAST_FILES_BY_MARKER[t] for t in tokens))
        if collection_path.is_file() and collection_path.name.startswith("test_"):
            return collection_path.name not in allowed
    return None


def pytest_collection_modifyitems(items):
    for item in items:
        if not (item.get_closest_marker("s1_fast") or item.get_closest_marker("s5")):
            item.add_marker(pytest.mark.legacy_audit)
