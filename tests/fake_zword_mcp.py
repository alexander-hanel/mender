"""Small stdio peer for exercising Mender's real MCP transport in tests."""
import argparse
import json
import sys
import time
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument('--store', required=True)
p.add_argument('--import-root', required=True)
p.add_argument('--mode', default='normal')
args = p.parse_args()
store = Path(args.store)
store.mkdir(parents=True)
schema = {'type': 'object', 'properties': {
    'path': {'type': 'string'}, 'name': {'type': 'string'}, 'address': {'type': 'string'},
    'offset': {'type': 'integer', 'minimum': 0}, 'max_bytes': {'type': 'integer'},
    'max_reply_bytes': {'type': 'integer'}, 'instruction_limit': {'type': 'integer'}}}
calls = 0
for line in sys.stdin:
    message = json.loads(line)
    if 'id' not in message:
        continue
    method = message['method']
    if method == 'initialize':
        result = {'protocolVersion': message['params']['protocolVersion'],
                  'capabilities': {'tools': {}}, 'serverInfo': {'name': 'test-zword', 'version': '1'}}
    elif method == 'tools/list':
        names = [] if args.mode == 'missing' else ['decompile', 'find_function', 'callers', 'callees']
        result = {'tools': [{'name': name, 'description': 'Fixture analysis', 'inputSchema': schema} for name in names]}
    elif method == 'tools/call':
        calls += 1
        (store / f'call-{calls}.json').write_text(json.dumps(message['params']))
        if args.mode == 'timeout':
            time.sleep(5)
        if args.mode == 'closed':
            sys.exit(0)
        if args.mode == 'error':
            body = {'error': 'No such function', 'status': 'failed'}
        elif args.mode == 'preparing' and calls == 1:
            body = {'status': 'preparing'}
        else:
            body = {'status': 'complete', 'analysis_status': 'partial',
                    'address': message['params']['arguments'].get('address', '0x140001000'),
                    'pseudocode': 'int quotient(int a, int b) { return a / b; }',
                    'complete_text': False, 'next_offset': 8,
                    'next_call': {'tool': 'decompile', 'arguments': {'offset': 8}}}
            if message['params']['arguments'].get('offset') == 8:
                body.update(pseudocode='/* caller checks neither zero nor signed overflow */',
                            complete_text=True, next_offset=None)
            if args.mode == 'large':
                body['pseudocode'] = 'quoted "漢字"\\n' * 6000
            if args.mode == 'oversize':
                body['pseudocode'] = 'X' * (1024 * 1024 + 1)
            if args.mode == 'wrong_identity':
                body['binary_id'] = 'f' * 64
        result = {'isError': args.mode == 'error',
                  'content': [{'type': 'text', 'text': json.dumps(body)}]}
    elif method == 'ping':
        result = {}
    else:
        print(json.dumps({'jsonrpc': '2.0', 'id': message['id'],
                          'error': {'code': -32601, 'message': 'Unknown method'}}), flush=True)
        continue
    print(json.dumps({'jsonrpc': '2.0', 'id': message['id'], 'result': result}), flush=True)
