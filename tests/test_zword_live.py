"""Optional real-server check: set MENDER_ZWORD_MCP and MENDER_MINGW_X64."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from controller.model_agent import model_reply
from controller.pe import inspect_entry
from controller.server import atomic_json, digest
from tests.test_zword import REPAIR, final, model_server, tool


@unittest.skipUnless(os.environ.get('MENDER_ZWORD_MCP'), 'Set MENDER_ZWORD_MCP for the live Zword check')
class LiveZwordTests(unittest.TestCase):
    def test_real_pe_decompilation_through_the_model_tool_loop(self):
        compiler = os.environ.get('MENDER_MINGW_X64') or shutil.which('x86_64-w64-mingw32-gcc')
        if not compiler:self.skipTest('MinGW is needed to build the original Windows fixture')
        replies = [tool('zword_tool_schema', {'tool': 'decompile'}),
                   tool('zword_call', {'tool': 'decompile', 'arguments': {'export': 'quotient'}}), final(REPAIR)]
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder = root/'incidents/division'
            folder.mkdir(parents=True)
            binary = folder/'source.exe'
            subprocess.run([compiler, '-O2', '-o', str(binary), str(Path(__file__).with_name('noncooperating.c'))],
                           check=True, capture_output=True)
            entry = inspect_entry(binary, symbol='quotient')
            abi = {**entry, 'calling_convention': 'win64', 'return_type': 'i32',
                   'argument_types': ['i32', 'i32'], 'target_module': 'division.exe', 'variadic': False}
            atomic_json(folder/'metadata.json', {'incident_id': 'division', 'sample_id': 'division',
                        'executable': 'division.exe', 'source_sha256': digest(binary)})
            config = {'base_url': url, 'model': 'scripted-live-check',
                      'zword': {'command': [os.environ['MENDER_ZWORD_MCP']], 'tools': ['decompile']}}
            payload = {'evidence': {'source_sha256': digest(binary)}, 'abi': abi,
                       'required_behavior': 'Signed division with zero and overflow checks.', 'previous_failure': None}
            result = model_reply(config, payload, folder=folder, trace=root/'trace')
            self.assertEqual(result, REPAIR)
            receipt = json.loads((root/'trace/zword/calls/0001.json').read_text())
            self.assertFalse(receipt['response'].get('isError', False))
            self.assertIn('pseudocode', json.dumps(receipt['response']))
            self.assertEqual(receipt['module_sha256'], digest(binary))
            self.assertIn('pseudocode', requests[-1]['messages'][-1]['content'])


if __name__ == '__main__':
    unittest.main()
