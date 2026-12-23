"""Verify lab configuration and command boundaries without contacting a host."""
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import hyperv_transport as transport


class HyperVTransportTests(unittest.TestCase):
    def environment(self):
        return {'MENDER_HYPERV_HOST': 'lab-host',
                'MENDER_HYPERV_VM': "Repair VM 'one'; $test",
                'MENDER_GUEST_CREDENTIAL': "D:/Lab Config/guest's credential.xml",
                'MENDER_HYPERV_BOOTSTRAP': 'D:/Lab Jobs',
                'MENDER_GUEST_ROOT': 'E:/Mender Lab',
                'MENDER_SSH_CONFIG': 'ssh config'}

    def test_configuration_requires_explicit_machine_selection(self):
        with self.assertRaisesRegex(ValueError, 'MENDER_HYPERV_HOST'):
            transport.configuration({})
        host, settings, config = transport.configuration(self.environment())
        self.assertEqual(host, 'lab-host')
        self.assertEqual(settings['worker_config'], 'E:/Mender Lab/worker/worker.json')
        self.assertEqual(config, 'ssh config')

    def test_invalid_transport_targets_are_rejected_before_connecting(self):
        for key, value in (('MENDER_HYPERV_HOST', '-oProxyCommand=example'),
                           ('MENDER_GUEST_CREDENTIAL', '../credential.xml'),
                           ('MENDER_GUEST_ROOT', 'C:/lab/../elsewhere'),
                           ('MENDER_HYPERV_VM', 'name\ncommand')):
            with self.subTest(key=key), self.assertRaises(ValueError):
                transport.configuration({**self.environment(), key: value})
        for name in ('../result.json', 'bad name.json', '..'):
            with self.subTest(name=name), patch.dict('os.environ', self.environment(), clear=True), \
                    patch.object(transport.subprocess, 'run') as run:
                with self.assertRaises(ValueError):
                    transport.fetch('mender-test', name, 'output')
                run.assert_not_called()

    def test_submit_transfers_configuration_as_data_and_quotes_local_paths(self):
        with tempfile.TemporaryDirectory(prefix='mender transport ') as directory:
            work = Path(directory) / 'mender-test.1234'
            work.mkdir()
            (work / 'check.ps1').write_text('exit 0', encoding='utf-8')
            (work / 'input.zip').write_bytes(b'test')
            with patch.dict('os.environ', self.environment(), clear=True), \
                    patch.object(transport.subprocess, 'run') as run:
                transport.submit(work)
            calls = [call.args[0] for call in run.call_args_list]
            self.assertEqual(len(calls), 7)
            scripts = [base64.b64decode(args[-1].split()[-1]).decode('utf-16le')
                       for args in calls if args[0] == 'ssh']
            self.assertEqual(len(scripts), 2)
            for script in scripts:
                self.assertIn('mender-test.1234', script)
                self.assertNotIn(self.environment()['MENDER_HYPERV_VM'], script)
                self.assertNotIn(self.environment()['MENDER_GUEST_CREDENTIAL'], script)
            transfers = [args for args in calls if args[0] == 'scp']
            self.assertEqual(len(transfers), 5)
            self.assertIn(str(work / 'input.zip'), transfers[1])
            self.assertEqual({args[-1].rsplit('/', 1)[-1] for args in transfers},
                             {'check.ps1', 'input.zip', 'lab.json', 'hyperv_session.ps1', 'verify.ps1'})
            self.assertEqual(json.loads((work / 'lab.json').read_text())['vm_name'],
                             self.environment()['MENDER_HYPERV_VM'])
            for call in run.call_args_list:
                self.assertTrue(call.kwargs['check'])
                self.assertNotIn('shell', call.kwargs)

    def test_fetch_uses_configured_result_directory(self):
        with patch.dict('os.environ', self.environment(), clear=True), \
                patch.object(transport.subprocess, 'run') as run:
            transport.fetch('mender-test', 'result.json', 'local result.json')
        args = run.call_args.args[0]
        self.assertEqual(args[-2:], ['lab-host:D:/Lab Jobs/mender-test/result.json', 'local result.json'])
        self.assertIn('ssh config', args)


if __name__ == '__main__':
    unittest.main()
