# SPDX-License-Identifier: MIT
"""Expose the original-media range/checksum tests to repository discovery."""
from pathlib import Path
import importlib.util
import sys


DIRECTORY = Path(__file__).resolve().parents[1] / 'scripts/route_a_rootfs'


def load_tests(loader, tests, pattern):
    spec = importlib.util.spec_from_file_location('route_a_rootfs_fetch_tests', DIRECTORY / 'test_fetch_member.py')
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(DIRECTORY))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return loader.loadTestsFromModule(module)
