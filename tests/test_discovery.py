"""Unknown binaries may be investigated and built without becoming self-approved."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from controller.mcp import IncidentWork
from controller.model_agent import run, model_reply
from controller.policy import release_gate
from controller.server import atomic_json, digest
from mender.storage import fits
from tests.test_zword import incident, settings, model_server, tool, final, REPAIR
from tests.test_crash import dump_bytes


def proposed(checksum, address='0x140001000', artifact='evidence-0001'):
    return {'hypothesis': 'Fault observed in unchecked arithmetic.',
            'proposed_fix': 'Handle invalid operands at the operation boundary.',
            'uncertainty': 'The intended error result is inferred, not independently specified.',
            'required_behavior': 'Preserve valid arithmetic; return an error value for invalid operands.',
            'target': {'module_sha256': checksum, 'address': address, 'calling_convention': 'win64',
                       'return_type': 'i32', 'argument_types': ['i32', 'i32'], 'variadic': False},
            'evidence': {key: [artifact] for key in ('target', 'calling_convention', 'return_type', 'argument_types', 'behavior')},
            'confidence': {'target': 'high', 'signature': 'medium', 'behavior': 'low'},
            'assumptions': ['Caller will accept the proposed error value.'], 'alternatives': ['Repair the caller.'],
            'validation_requirements': ['Check error propagation and healthy inputs independently.']}


class DiscoveryTests(unittest.TestCase):
    def prepare(self, root, url, **options):
        folder, payload = incident(root)
        # Keep private test data on disk: neither discovery nor source generation
        # may read it, including when a present contract is invalid/incomplete.
        config = root/'model.json'
        atomic_json(config, {**settings(url), **options})
        contract = root/'contracts/sample.json'
        saved = contract.read_bytes()
        contract.unlink()
        (folder/'private-acceptance.json').write_bytes(saved)
        return folder, config, payload['abi']['target_module_sha256']

    def test_unknown_binary_can_be_investigated_and_built_without_validation_or_publication(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}),
                       lambda request: final(proposed(json.loads(request['messages'][1]['content'])['evidence']['source_sha256'])),
                       tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}), final(REPAIR)]
            with model_server(replies) as (url, requests):
                folder, config, checksum = self.prepare(root, url)
                dll = root/'candidate/shim.dll'; dll.parent.mkdir(); dll.write_bytes(b'compiled-test-artifact')
                built = {'shim_sha256': digest(dll), 'shim_path': str(dll),
                         'complexity': {'automatic_eligible': True, 'score': 1}}
                with patch.object(IncidentWork, 'build_shim', return_value=built) as build, patch.object(
                        IncidentWork, 'publish_patch') as publish, patch.object(IncidentWork, 'record_validation') as validate:
                    result = run(root, 'case', config)
                build.assert_called_once_with('case', architecture='intel64', mode='inline')
                publish.assert_not_called(); validate.assert_not_called()
                self.assertEqual(result['investigation_status'], 'candidate_built')
                self.assertEqual(result['reason'], 'independent_acceptance_required')
                self.assertFalse(result['candidate']['executed'])
                self.assertFalse((root/'contracts/sample.json').exists())
                self.assertNotIn('PRIVATE_ACCEPTANCE_SENTINEL', json.dumps(requests))
                report = json.loads((folder/'investigation.json').read_text())
                self.assertEqual(report['proposal']['abi']['entry_prefix_hex'], '90'*16)
                self.assertFalse(report['publication_eligible'])
                self.assertEqual(report['proposal']['confidence']['assessment_source'], 'model_not_independently_verified')
                self.assertTrue((dll.parent/'investigation.json').exists())
                analysis = json.loads((folder/'analysis.json').read_text())
                with self.assertRaisesRegex(ValueError, 'contract is missing'):
                    release_gate(root, 'sample', checksum, analysis, REPAIR['shim_source'], {})

    def test_fault_offset_is_only_a_seed_and_agent_can_select_another_decompiled_function(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001100'}}),
                   lambda request: final(proposed(json.loads(request['messages'][1]['content'])['evidence']['source_sha256'], '0x140001100'))]
        with tempfile.TemporaryDirectory() as temp, model_server(replies) as (url, requests):
            root = Path(temp); folder, config, checksum = self.prepare(root, url)
            dump = folder/'crash.dmp'; dump.write_bytes(dump_bytes())
            info = json.loads((folder/'metadata.json').read_text());info['dump_sha256'] = digest(dump)
            atomic_json(folder/'metadata.json', info)
            with patch.object(IncidentWork, 'build_shim') as build:
                result = run(root, 'case', config, investigate_only=True)
            build.assert_not_called()
            self.assertEqual(result['investigation_status'], 'proposed')
            context = json.loads(requests[0]['messages'][1]['content'])['zword_context']
            self.assertEqual(context['target']['address'], '0x140001005')
            report = json.loads((folder/'investigation.json').read_text())
            self.assertEqual(report['proposal']['abi']['target_rva'], 0x1100)

    def test_unsupported_signature_is_preserved_without_guessing_a_scalar_abi(self):
        def answer(request):
            value = proposed(json.loads(request['messages'][1]['content'])['evidence']['source_sha256'])
            value['target']['return_type'] = 'struct_result'
            return final(value)
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}), answer]
        with tempfile.TemporaryDirectory() as temp, model_server(replies) as (url, _):
            root = Path(temp);folder, config, _ = self.prepare(root, url)
            with patch.object(IncidentWork, 'build_shim') as build:
                result = run(root, 'case', config)
            build.assert_not_called()
            self.assertEqual(result['reason'], 'unsupported_proposed_signature')
            self.assertEqual(json.loads((folder/'investigation.json').read_text())['proposal']['abi']['return_type'], 'struct_result')

    def test_fabricated_or_wrong_target_evidence_cannot_reach_compilation(self):
        for error in ('wrong_function', 'wrong_module', 'invented_artifact', 'schema_artifact',
                      'oversized_signature', 'malformed_signature'):
            def answer(request, error=error):
                value = proposed(json.loads(request['messages'][1]['content'])['evidence']['source_sha256'])
                if error == 'wrong_function': value['target']['address'] = '0x140001100'
                if error == 'wrong_module': value['target']['module_sha256'] = 'f'*64
                if error == 'invented_artifact': value['evidence']['target'] = ['evidence-9999']
                if error == 'schema_artifact': value['evidence']['behavior'] = ['evidence-0002']
                if error == 'oversized_signature': value['target']['return_type'] = 'x'*129
                if error == 'malformed_signature': value['target']['argument_types'] = {'first': 'i32'}
                return final(value)
            replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}),
                       tool('zword_tool_schema', {'tool': 'decompile'}), answer]
            with self.subTest(error=error), tempfile.TemporaryDirectory() as temp, model_server(replies) as (url, _):
                root = Path(temp);folder, config, _ = self.prepare(root, url)
                with patch.object(IncidentWork, 'build_shim') as build:
                    result = run(root, 'case', config)
                build.assert_not_called()
                self.assertEqual(result['reason'], 'investigation_failed')

    def test_equivalent_microsoft_x64_name_keeps_the_inferred_types(self):
        def answer(request):
            value=proposed(json.loads(request['messages'][1]['content'])['evidence']['source_sha256'])
            value['target']['calling_convention']='microsoft_x64'
            return final(value)
        replies=[tool('zword_call',{'tool':'decompile','arguments':{'address':'0x140001000'}}),answer]
        with tempfile.TemporaryDirectory() as temp, model_server(replies) as (url,_):
            root=Path(temp);folder,config,_=self.prepare(root,url)
            result=run(root,'case',config,investigate_only=True)
            self.assertEqual(result['investigation_status'],'proposed')
            report=json.loads((folder/'investigation.json').read_text())['proposal']
            self.assertTrue(report['build_eligible'])
            self.assertEqual(report['abi']['calling_convention'],'win64')
            self.assertEqual(report['abi']['argument_types'],['i32','i32'])
            self.assertEqual(report['signature_normalizations'],[
                {'field':'calling_convention','reported':'microsoft_x64','canonical':'win64'}])

    def test_mcp_report_and_evidence_pages_are_bounded_and_bound_to_the_run(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}),
                   lambda request: final(proposed(json.loads(request['messages'][1]['content'])['evidence']['source_sha256']))]
        with tempfile.TemporaryDirectory() as temp, model_server(replies) as (url, _):
            root = Path(temp);folder, config, _ = self.prepare(root, url)
            run(root, 'case', config, investigate_only=True)
            work = IncidentWork(root, None, 'unused')
            summary = work.get_investigation('case')
            self.assertTrue(fits(summary))
            for artifact in ['report', 'evidence-0001']:
                offset, text = 0, ''
                while offset is not None:
                    page = work.read_investigation_artifact('case', artifact, offset, summary['run_id'])
                    self.assertTrue(fits(page));text += page['text'];offset = page['next_offset']
                self.assertIsInstance(json.loads(text), dict)
            with self.assertRaises(ValueError):work.read_investigation_artifact('case', '../../contracts/sample')
            artifact = folder/'model-runs'/summary['run_id']/'discovery/zword/artifacts/evidence-0001.json'
            artifact.write_text('{}')
            with self.assertRaises(ValueError):work.read_investigation_artifact('case', 'evidence-0001')
            # Longer investigations can exceed the four-digit display padding.
            extended=artifact.with_name('evidence-10000.json')
            extended.write_text('{"is_error":false,"result":{"status":"captured"}}')
            index_path=artifact.parent/'index.json';index=json.loads(index_path.read_text())
            index.append({'artifact_id':'evidence-10000','kind':'crash_memory','bytes':extended.stat().st_size,
                          'sha256':digest(extended)})
            atomic_json(index_path,index)
            self.assertEqual(work.read_investigation_artifact('case','evidence-10000')['next_offset'],None)
            # A retained report can contain a long unsupported signature. Keep
            # summary responses bounded and leave the complete value pageable.
            report_path = folder/'investigation.json'
            report = json.loads(report_path.read_text())
            report['proposal']['abi']['argument_types'] = ['\\'*128]*32
            atomic_json(report_path, report)
            bounded = work.get_investigation('case')
            self.assertTrue(fits(bounded))
            self.assertIn('abi', bounded['paged_fields'])
            other_run = 'f'*32
            atomic_json(folder/'model-runs'/other_run/'investigation.json', report)
            with self.assertRaises(ValueError): work.get_investigation('case', other_run)

    def test_failed_decompilation_can_only_produce_a_report_of_missing_evidence(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}),
                   final({'defer_reason': 'Unable to reconstruct this function.'})]
        with tempfile.TemporaryDirectory() as temp, model_server(replies) as (url, _):
            root=Path(temp);folder,config,_=self.prepare(root,url)
            value=json.loads(config.read_text());value['zword']['command'][-1]='error';atomic_json(config,value)
            result=run(root,'case',config)
            self.assertEqual(result['reason'],'investigation_needs_more_evidence')
            self.assertFalse((folder/'shim.c').exists())
            work=IncidentWork(root,None,'unused')
            self.assertEqual(work.get_investigation('case')['artifact_index_id'],'index')
            index=work.read_investigation_artifact('case','index')
            self.assertTrue(fits(index))
            self.assertEqual(json.loads(index['text'])[0]['artifact_id'],'evidence-0001')

    def test_an_explicit_deadline_does_not_disable_tools_before_it_expires(self):
        def slow_request(request):
            time.sleep(6.2)
            return tool('zword_tool_schema', {'tool': 'decompile'})
        replies=[slow_request, tool('zword_tool_schema', {'tool':'callers'}),
                 final({'defer_reason':'More caller evidence is required.'})]
        with tempfile.TemporaryDirectory() as temp, model_server(replies) as (url, requests):
            root=Path(temp);folder,config,_=self.prepare(root,url)
            value=json.loads(config.read_text());value['zword']['analysis_timeout_seconds']=8
            atomic_json(config,value)
            result=run(root,'case',config,investigate_only=True)
            self.assertEqual(result['reason'],'investigation_needs_more_evidence')
            self.assertEqual(len(requests),3)
            self.assertIn('tools',requests[1])
            context=json.loads(requests[1]['messages'][1]['content'])['zword_context']
            self.assertIsNone(context['remaining_tool_calls'])
            self.assertLessEqual(context['remaining_analysis_seconds'],2)
            report=json.loads((folder/'investigation.json').read_text())
            self.assertEqual(report['evidence_gap'],'More caller evidence is required.')

    def test_exhausted_model_output_is_reported_before_json_parsing_or_building(self):
        reply=({'role':'assistant','content':''},'length')
        with tempfile.TemporaryDirectory() as temp, model_server([reply]) as (url, requests):
            root=Path(temp);folder,config,_=self.prepare(root,url,max_output_tokens=8192)
            with patch.object(IncidentWork,'build_shim') as build:
                result=run(root,'case',config)
            build.assert_not_called()
            self.assertEqual(result['reason'],'investigation_failed')
            self.assertEqual(requests[0]['max_tokens'],8192)
            report=json.loads((folder/'investigation.json').read_text())
            self.assertIn('token budget exhausted',report['error']['message'])
            self.assertNotIn('JSONDecodeError',report['error']['type'])


if __name__ == '__main__': unittest.main()
