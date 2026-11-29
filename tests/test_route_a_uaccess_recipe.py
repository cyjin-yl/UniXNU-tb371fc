"""Reject incomplete build phases before any target input or output is touched."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import build_route_a_uaccess as build


class UaccessRecipeTests(unittest.TestCase):
    def arguments(self, output):
        values = ['build_route_a_uaccess.py']
        for option in ('copyio-report', 'baseline-native', 'filelist', 'link-recipe', 'link-environment'):
            values += ['--' + option, '/does-not-exist/' + option]
        return values + ['--copyio-report-sha256', '0' * 64, '--output', str(output)]

    def test_complete_phase_requires_arm_init_before_reading_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'new-output'
            with patch.object(sys, 'argv', self.arguments(output)):
                with self.assertRaisesRegex(ValueError, 'requires both arm_init receipt arguments'):
                    build.main()
            self.assertFalse(output.exists())

    def test_copyio_only_cannot_ignore_supplied_arm_init(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'new-output'
            args = self.arguments(output) + ['--copyio-only', '--arm-init-report', '/unused']
            with patch.object(sys, 'argv', args):
                with self.assertRaisesRegex(ValueError, 'must not silently ignore arm_init'):
                    build.main()
            self.assertFalse(output.exists())

    def test_portable_stage_receipts_are_not_compiler_success(self):
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / 'stage.json'
            for label in ('copyio', 'arm_init'):
                with self.subTest(label=label):
                    data = json.dumps(dict(schema='route-a-' + label.replace('_', '-') +
                        '-native-pan-portable-v1', status='staged', stage_only=True)).encode()
                    receipt.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, 'compile or machine-code gate did not pass'):
                        build.qualified_object(label, receipt, hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    unittest.main()
