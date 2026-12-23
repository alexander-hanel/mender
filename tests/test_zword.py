"""Tool-driven repair diagnosis over actual HTTP and stdio test transports."""
import asyncio
import hashlib
import json
import struct
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from controller.model_agent import model_reply, run
from controller.pe import inspect_entry
from controller.server import atomic_json, digest
from controller.zword import Artifacts, ZwordError, configuration, encoded, open_zword
from tests.release_fixture import prepare_release


REPAIR = {'hypothesis': 'Unchecked divisor', 'proposed_fix': 'Handle zero and overflow',
          'uncertainty': 'Known fixture contract',
          'shim_source': 'int MenderPatchPrepare(void){return 1;} '
          'int MENDER_TARGET_CALL MenderRepair(int a,int b){if(!b)return 0;'
          'if(a==(-2147483647-1)&&b==-1)return 2147483647;return a/b;}'}


def tool(name, arguments, identifier='call_1'):
    return {'role': 'assistant', 'content': None, 'tool_calls': [
        {'id': identifier, 'type': 'function', 'function': {'name': name, 'arguments': json.dumps(arguments)}}]}


def final(value):
    return {'role': 'assistant', 'content': json.dumps(value)}


@contextmanager
def model_server(replies):
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            requests.append(request)
            response = replies[len(requests) - 1]
            if callable(response):response = response(request)
            choice = {'message': response}
            if isinstance(response, tuple):choice = {'message': response[0], 'finish_reason': response[1]}
            data = encoded({'choices': [choice]})
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}/v1', requests
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def incident(root):
    """Construct a minimal x64 PE; no compiler is needed for protocol tests."""
    folder = root / 'incidents/case'
    folder.mkdir(parents=True)
    data = bytearray(1024)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HH', data, 0x84, 0x8664, 1)
    struct.pack_into('<H', data, 0x94, 240)
    struct.pack_into('<H', data, 0x98, 0x20b)
    struct.pack_into('<Q', data, 0x98+24, 0x140000000)
    struct.pack_into('<II', data, 0x98+56, 0x2000, 512)
    struct.pack_into('<I', data, 0x98+108, 16)
    section = 0x98+240
    struct.pack_into('<IIII', data, section+8, 512, 0x1000, 512, 512)
    struct.pack_into('<I', data, section+36, 0x60000020)
    data[512:544] = b'\x90' * 32
    binary = folder/'source.exe'
    binary.write_bytes(data)
    checksum = digest(binary)
    abi = {**inspect_entry(binary, rva=4096), 'calling_convention': 'win64',
           'return_type': 'i32', 'argument_types': ['i32', 'i32'],
           'target_module': 'sample.exe', 'variadic': False}
    atomic_json(folder/'metadata.json', {'incident_id': 'case', 'sample_id': 'sample',
                                       'executable': 'sample.exe', 'source_sha256': checksum})
    atomic_json(folder/'analysis.json', {'source_sha256': checksum, 'abi': abi})
    shim = root/'placeholder.dll'
    shim.write_bytes(b'fixture')
    prepare_release(root, 'case', shim, {})
    contract = json.loads((root/'contracts/sample.json').read_text())
    contract['required_behavior'] = 'Preserve signed division; define zero and signed-overflow cases.'
    contract['cases'][0]['expected_stdout'] = 'PRIVATE_ACCEPTANCE_SENTINEL'
    atomic_json(root/'contracts/sample.json', contract)
    return folder, {'evidence': {'source_sha256': checksum}, 'abi': abi,
                    'required_behavior': contract['required_behavior'], 'previous_failure': None}


def settings(url, mode='normal', **extra):
    zword = {'command': [sys.executable, '-u', str(Path(__file__).with_name('fake_zword_mcp.py')), '--mode', mode],
             'tools': ['decompile', 'find_function', 'callers', 'callees'], **extra}
    return {'base_url': url, 'model': 'scripted-test', 'validation_command': ['unused'], 'zword': zword}


class ZwordTests(unittest.TestCase):
    def test_default_analysis_can_continue_past_sixteen_calls_without_request_timeouts(self):
        import urllib.request
        replies=[tool('zword_call',{'tool':'decompile','arguments':{'address':'0x140001000'}})]
        replies += [tool('read_analysis_artifact',{'artifact_id':'evidence-0001'}) for _ in range(19)]
        replies.append(final(REPAIR))
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url,requests):
            root=Path(tmp);folder,payload=incident(root)
            with patch('controller.model_agent.urllib.request.urlopen',wraps=urllib.request.urlopen) as send:
                result=model_reply(settings(url),payload,folder=folder,trace=root/'trace')
            self.assertEqual(result,REPAIR)
            self.assertEqual(len(requests),21)
            self.assertTrue(all(call.kwargs['timeout'] is None for call in send.call_args_list))
            context=json.loads(requests[-1]['messages'][1]['content'])['zword_context']
            self.assertIsNone(context['remaining_tool_calls'])
            self.assertIsNone(context['remaining_analysis_seconds'])
            self.assertIn('tools',requests[-1])
            self.assertNotIn('max_tokens',requests[-1])

    def test_decompiling_a_different_function_does_not_qualify_the_target(self):
        replies=[tool('zword_call',{'tool':'decompile','arguments':{'address':'0x140001100'}}),final(REPAIR)]
        with tempfile.TemporaryDirectory() as tmp,model_server(replies) as (url,requests):
            root=Path(tmp);folder,payload=incident(root)
            result=model_reply(settings(url),payload,folder=folder,trace=root/'trace')
            self.assertIn('repair target',result['defer_reason'])

    def test_model_drives_mcp_followups_and_source_reaches_build_without_prepared_evidence(self):
        replies = [tool('zword_tool_schema', {'tool': 'decompile'}),
                   tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}}),
                   tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000', 'offset': 8}}),
                   final(REPAIR)]
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, _ = incident(root)
            config = root/'model.json'
            atomic_json(config, settings(url))
            with patch('controller.mcp.IncidentWork.build_shim', return_value={
                    'complexity': {'automatic_eligible': False, 'defer_reasons': ['test_stops_before_validation']}}) as build:
                result = run(root, 'case', config)
            self.assertEqual(result['status'], 'deferred')
            build.assert_called_once_with('case', architecture='intel64', mode='inline')
            self.assertEqual(json.loads((folder/'analysis.json').read_text())['proposed_fix'], REPAIR['proposed_fix'])
            self.assertFalse((folder/'model-evidence.json').exists())
            self.assertNotIn('PRIVATE_ACCEPTANCE_SENTINEL', json.dumps(requests))
            attempts = list((folder/'model-runs').glob('*/attempt-0'))
            self.assertEqual(len(attempts), 1)
            records = list((attempts[0]/'zword/calls').glob('*.json'))
            self.assertEqual(len(records), 2)
            last = json.loads(sorted(records)[-1].read_text())
            self.assertEqual(last['arguments']['offset'], 8)
            self.assertTrue(Path(last['arguments']['path']).is_relative_to(attempts[0]/'zword/inputs'))
            self.assertEqual([p.suffix for p in (attempts[0]/'zword/inputs').iterdir()], ['.exe'])
            self.assertIn('partial', requests[-1]['messages'][-1]['content'])
            for request in requests:
                self.assertLessEqual(len(encoded(request)), 32768)
                self.assertNotIn('Authorization', request)
            self.assertEqual(len(list(attempts[0].glob('*-request.json'))), 4)

    def test_large_results_are_pageable_and_context_evicts_complete_exchanges(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}})] * 7
        replies.append(tool('read_analysis_artifact', {'artifact_id': 'evidence-0001', 'offset': 0}))
        replies.append(final({'defer_reason': 'Need more evidence'}))
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, payload = incident(root)
            result = model_reply(settings(url, 'large', max_context_bytes=16384), payload,
                                 folder=folder, trace=root/'trace')
            self.assertIn('defer_reason', result)
            self.assertEqual(len(requests), 9)
            self.assertIn('evidence-0001', requests[-1]['messages'][-1]['content'])
            self.assertTrue(any(json.loads(r['messages'][1]['content'])['discarded_tool_exchanges'] > 0 for r in requests))
            for request in requests:
                self.assertLessEqual(len(encoded(request)), 16384)
                pending = set()
                for message in request['messages']:
                    if message['role'] == 'assistant':pending.update(c['id'] for c in message.get('tool_calls', []))
                    if message['role'] == 'tool':
                        self.assertIn(message['tool_call_id'], pending)
                        pending.remove(message['tool_call_id'])
                        self.assertLessEqual(len(message['content'].encode()), 8192)
                self.assertFalse(pending)
            saved = root/'trace/zword/artifacts/evidence-0001.json'
            self.assertGreater(saved.stat().st_size, 8192)
            self.assertIn('漢字', saved.read_text())

    def test_artifact_pages_round_trip_unicode_and_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Artifacts(tmp, 1024)
            value = {'pseudocode': '"漢字"\\n' * 1000, 'complete_text': False, 'next_offset': 32}
            identifier = store.add('decompile', value)
            pieces, offset = [], 0
            while offset is not None:
                page = store.page(identifier, offset)
                self.assertLessEqual(len(encoded(page)), 1024)
                pieces.append(page['text'])
                offset = page['next_offset']
            self.assertEqual(json.loads(''.join(pieces)), value)
            with self.assertRaises(ValueError):store.page('../../contracts/sample')

    def test_unknown_binary_or_path_override_never_reaches_zword(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'module_sha256': 'f'*64, 'arguments': {}}),
                   tool('zword_call', {'tool': 'decompile', 'arguments': {'path': '/outside/secret'}}),
                   final(REPAIR)]
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, payload = incident(root)
            result = model_reply(settings(url), payload, folder=folder, trace=root/'trace')
            self.assertIn('No successful Zword', result['defer_reason'])
            self.assertFalse(list((root/'trace/zword/calls').glob('*.json')))
            self.assertIn('not part of this incident', requests[1]['messages'][-1]['content'])

    def test_changed_binary_is_rejected_before_model_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder, payload = incident(root)
            with (folder/'source.exe').open('ab') as stream:stream.write(b'changed')
            with patch('controller.model_agent.model_message') as model:
                with self.assertRaisesRegex(ZwordError, 'changed'):
                    model_reply(settings('http://unused'), payload, folder=folder, trace=root/'trace')
                model.assert_not_called()

    def test_wrong_module_basename_is_rejected_before_model_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);folder,payload=incident(root)
            payload['abi']['target_module']='different.exe'
            with patch('controller.model_agent.model_message') as model:
                with self.assertRaisesRegex(ZwordError,'module name'):
                    model_reply(settings('http://unused'),payload,folder=folder,trace=root/'trace')
                model.assert_not_called()

    def test_preparing_is_retried_by_model_and_budget_is_enforced(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}})] * 2
        replies.append(final(REPAIR))
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, payload = incident(root)
            self.assertEqual(model_reply(settings(url, 'preparing', max_tool_calls=2), payload,
                                         folder=folder, trace=root/'trace'), REPAIR)
            self.assertIn('preparing', requests[1]['messages'][-1]['content'])
            self.assertNotIn('tools', requests[2])
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, payload = incident(root)
            result = model_reply(settings(url, 'preparing', max_tool_calls=1), payload,
                                 folder=folder, trace=root/'trace')
            self.assertIn('budget exhausted', result['defer_reason'])
            self.assertEqual(len(list((root/'trace/zword/calls').glob('*.json'))), 1)

    def test_tool_error_does_not_count_as_decompilation(self):
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'name': 'missing'}}), final(REPAIR)]
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, payload = incident(root)
            result = model_reply(settings(url, 'error'), payload, folder=folder, trace=root/'trace')
            self.assertIn('No successful Zword', result['defer_reason'])
            self.assertIn('No such function', requests[1]['messages'][-1]['content'])

    def test_missing_server_and_timeout_are_explicit_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder, payload = incident(root)
            config = settings('http://unused')
            config['zword']['command'] = [str(root/'missing-server')]
            with self.assertRaises(ZwordError):
                model_reply(config, payload, folder=folder, trace=root/'missing')
        replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'name': 'quotient'}})]
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
            root = Path(tmp)
            folder, payload = incident(root)
            with self.assertRaises(ZwordError):
                model_reply(settings(url, 'timeout', call_timeout_seconds=1), payload,
                            folder=folder, trace=root/'trace')
            receipt = json.loads((root/'trace/zword/calls/0001.json').read_text())
            self.assertIn('error', receipt)

    def test_oversized_and_misidentified_responses_cannot_produce_a_repair(self):
        for mode in ['oversize', 'wrong_identity', 'closed']:
            replies = [tool('zword_call', {'tool': 'decompile', 'arguments': {'address': '0x140001000'}})]
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url, requests):
                root = Path(tmp)
                folder, payload = incident(root)
                with self.assertRaises(ZwordError):
                    model_reply(settings(url, mode), payload, folder=folder, trace=root/'trace')
                self.assertEqual(len(requests), 1)
                self.assertFalse(list((root/'trace/zword/artifacts').glob('evidence-*.json')))

    def test_uploaded_dll_can_be_the_abi_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder, payload = incident(root)
            binary = bytearray((folder/'source.exe').read_bytes())
            binary[512] = 0x55
            checksum = hashlib.sha256(binary).hexdigest()
            (folder/'modules').mkdir()
            dll = folder/'modules'/(checksum+'.dll')
            dll.write_bytes(binary)
            info = json.loads((folder/'metadata.json').read_text())
            info['module_artifacts'] = [{'name': 'dependency.dll', 'sha256': checksum}]
            atomic_json(folder/'metadata.json', info)
            payload['abi'].update(inspect_entry(dll, rva=4096, prefix_length=32), target_module='dependency.dll')
            async def inspect():
                async with open_zword(configuration(settings('unused')['zword']), folder, root/'trace', payload['abi']) as bridge:
                    self.assertEqual(bridge.target['module_sha256'], checksum)
                    self.assertEqual(bridge.target['address'], '0x140001000')
                    self.assertEqual(len(bridge.modules), 2)
                    page = await bridge.dispatch('zword_call', {'tool': 'decompile', 'arguments': {'address': bridge.target['address']}})
                    self.assertIn(checksum, page['text'])
            asyncio.run(inspect())

    def test_configuration_keeps_store_and_import_root_private(self):
        defaults=configuration({'command':['zword-mcp']})
        for key in ('max_tool_calls','call_timeout_seconds','analysis_timeout_seconds'):
            self.assertIsNone(defaults[key])
        configured=configuration({'command':['zword-mcp'],'analysis_timeout_seconds':7200,
                                  'call_timeout_seconds':3600,'max_tool_calls':10000})
        self.assertEqual(configured['analysis_timeout_seconds'],7200)
        for option in ['--store', '--import-root=/outside', '--listen', '--connect']:
            with self.assertRaises(ValueError):configuration({'command': ['zword-mcp', option]})
        with self.assertRaises(ValueError):configuration({'command': ['zword-mcp'], 'max_tool_calls': 0})

    def test_model_failure_is_not_mislabeled_as_a_zword_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder, payload = incident(root)
            with patch('controller.model_agent.model_message', side_effect=OSError('Model endpoint unavailable')):
                with self.assertRaises(OSError):
                    model_reply(settings('http://unused'), payload, folder=folder, trace=root/'trace')


if __name__ == '__main__':
    unittest.main()
