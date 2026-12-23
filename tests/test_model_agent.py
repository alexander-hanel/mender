"""Model boundaries: identity, withheld tests, bounded evidence and explicit deferral."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from controller.model_agent import run
from controller.server import atomic_json
from tests.release_fixture import prepare_release


class ModelAgentTests(unittest.TestCase):
    def setup_case(self, root):
        folder=root/'incidents/case'
        atomic_json(folder/'metadata.json', {'incident_id':'case','sample_id':'sample','source_sha256':'a'*64})
        atomic_json(folder/'analysis.json', {'source_sha256':'a'*64})
        shim=root/'shim.dll';shim.write_bytes(b'placeholder')
        prepare_release(root,'case',shim,{})
        contract=root/'contracts/sample.json'
        value=json.loads(contract.read_text());value['required_behavior']='Preserve signed division for valid inputs.'
        atomic_json(contract,value)
        atomic_json(folder/'model-evidence.json',{'source_sha256':'a'*64,'decompiler':'int quotient(int a,int b){return a/b;}'})
        config=root/'model.json'
        atomic_json(config,{'base_url':'http://localhost:1/v1','model':'test','validation_command':['unused']})
        return folder,config

    def test_deferral_preserves_prompt_without_acceptance_cases(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            with patch('controller.model_agent.model_reply',return_value={'defer_reason':'More caller evidence needed'}) as model:
                self.assertEqual(run(root,'case',config)['status'],'deferred')
            payload=model.call_args.args[1]
            self.assertNotIn('cases',payload)
            self.assertNotIn('cases',payload['abi'])
            self.assertEqual(payload['required_behavior'],'Preserve signed division for valid inputs.')
            self.assertEqual(len(list((folder/'model-runs').glob('*/0-request.json'))),1)
            self.assertFalse((folder/'publication.json').exists())

    def test_bad_evidence_identity_never_reaches_model(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            atomic_json(folder/'model-evidence.json',{'source_sha256':'b'*64})
            with patch('controller.model_agent.model_reply') as model:
                with self.assertRaisesRegex(ValueError,'identity differs'):run(root,'case',config)
                model.assert_not_called()

    def test_external_analysis_adapter_has_no_default_deadline(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            (folder/'model-evidence.json').unlink()
            settings=json.loads(config.read_text())
            settings['evidence_command']=[sys.executable,'-c',
                "import json,sys;from pathlib import Path;Path(sys.argv[1]).write_text(json.dumps("
                "{'source_sha256':'a'*64,'decompiler':'adapter evidence'}))",'{output}']
            atomic_json(config,settings)
            with patch('controller.model_agent.subprocess.run',wraps=subprocess.run) as adapter, patch(
                    'controller.model_agent.model_reply',return_value={'defer_reason':'More evidence needed'}) as model:
                self.assertEqual(run(root,'case',config)['status'],'deferred')
            adapter.assert_called_once()
            self.assertIsNone(adapter.call_args.kwargs.get('timeout'))
            self.assertEqual(model.call_args.args[1]['evidence']['decompiler'],'adapter evidence')

    def test_unavailable_model_is_explicitly_deferred(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            with patch('controller.model_agent.model_reply',side_effect=OSError('offline')):
                self.assertEqual(run(root,'case',config)['reason'],'model_unavailable_or_invalid_response')
            self.assertEqual(json.loads((folder/'deferred.json').read_text())['error_type'],'OSError')

    def test_unconfigured_application_is_deferred_without_calling_model(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            (root/'contracts/sample.json').unlink()
            with patch('controller.model_agent.model_reply') as model:
                self.assertEqual(run(root,'case',config)['reason'],'application_contract_required')
                model.assert_not_called()

    def test_x86_abi_selects_x86_compilation(self):
        from tests.test_zword import REPAIR
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            path=root/'contracts/sample.json';contract=json.loads(path.read_text())
            contract['abi'].update(architecture='ia32',calling_convention='stdcall')
            atomic_json(path,contract)
            with patch('controller.model_agent.model_reply',return_value=REPAIR), patch(
                    'controller.mcp.IncidentWork.build_shim',return_value={'complexity':{'automatic_eligible':False}}) as build:
                self.assertEqual(run(root,'case',config)['status'],'deferred')
            build.assert_called_once_with('case',architecture='ia32',mode='inline')

    def test_invalid_dump_is_not_silently_replaced_with_static_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder,config=self.setup_case(root)
            (folder/'crash.dmp').write_bytes(b'invalid')
            with patch('controller.model_agent.model_reply') as model:
                self.assertEqual(run(root,'case',config)['reason'],'invalid_crash_evidence')
                model.assert_not_called()
