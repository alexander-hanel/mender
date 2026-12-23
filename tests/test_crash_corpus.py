import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tests.crash_corpus import trial
from tests.observe_windows_corpus import observe


class CrashCorpusTests(unittest.TestCase):
    def run_observations(self, fault_exit=0xc0000005, normal_output='7', fault_timeout=False):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);exe=root/'bug.exe';exe.write_bytes(b'unchanged-test-executable')
            bug={'id':'case','category':'crash','cases':[
                trial('fault',['fault'],-1,'crash'),trial('normal',['normal'],7),trial('control',['control'],9)]}
            def execution(command, **kwargs):
                case=command[-1]
                Path(command[2]).write_text('' if case=='fault' else normal_output if case=='normal' else '9')
                if case=='fault' and fault_timeout:Path(command[3]).write_text('timeout')
                return subprocess.CompletedProcess(command,fault_exit if case=='fault' else 0)
            with patch('tests.observe_windows_corpus.subprocess.run',side_effect=execution):
                rows=observe(exe,root/'runner.exe',{'bugs':[bug]},root/'results')
            self.assertEqual(len(rows[0]['observations']),6)
            self.assertEqual(rows[0]['repair_status'],'not_attempted')
            persisted=json.loads((root/'results/results.json').read_text())
            self.assertEqual(persisted['bugs'],rows)
            return rows[0]

    def test_baseline_requires_expected_fault_and_valid_controls(self):
        self.assertTrue(self.run_observations()['baseline_confirmed'])
        self.assertFalse(self.run_observations(fault_exit=2)['baseline_confirmed'])
        self.assertFalse(self.run_observations(normal_output='wrong')['baseline_confirmed'])

    def test_timeout_is_not_misreported_as_crash(self):
        row=self.run_observations(fault_exit=124,fault_timeout=True)
        self.assertFalse(row['baseline_confirmed'])
        self.assertEqual(len([v for v in row['observations'] if not v['passed']]),2)
