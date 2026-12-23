"""Incident-bound Zword MCP sessions and small, replayable evidence pages."""
import copy
import hashlib
import json
import re
import shutil
import time
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path, PureWindowsPath

from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .pe import inspect_entry, PeImage
from .server import atomic_json, digest
from .dump_memory import DumpMemory
from .events import emit

DEFAULT_TOOLS = ['decompile', 'find_function', 'callers', 'callees',
                 'list_functions', 'read_function']
MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_BINARY_BYTES = 128 * 1024 * 1024
HASH = re.compile(r'[a-f0-9]{64}')


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


class ZwordError(ValueError):
    """An unavailable or incompatible decompiler, distinct from a model failure."""


def configuration(value):
    if not isinstance(value, dict):
        raise ValueError('zword must be a configuration object')
    result = {'tools': DEFAULT_TOOLS, 'max_tool_calls': None, 'tool_reply_bytes': 8192,
              'max_context_bytes': 32768, 'call_timeout_seconds': None,
              'analysis_timeout_seconds': None, **value}
    command = result.get('command')
    if (not isinstance(command, list) or not command or
            any(not isinstance(part, str) or not part or '\0' in part for part in command)):
        raise ValueError('Configure zword.command as an executable and argument array')
    # These paths belong to this run; an operator-supplied shared store could
    # expose unrelated binaries or previously recorded solutions to the model.
    if any(part.split('=', 1)[0] in ('--store', '--import-root', '--listen', '--connect')
           for part in command[1:]):
        raise ValueError('Mender manages Zword store, import root and stdio transport')
    names = result['tools']
    if (not isinstance(names, list) or not 1 <= len(names) <= 32 or
            any(not isinstance(n, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', n) for n in names) or
            len(set(names)) != len(names) or 'decompile' not in names):
        raise ValueError('zword.tools must include decompile and unique tool names')
    for key in ('max_tool_calls', 'call_timeout_seconds', 'analysis_timeout_seconds'):
        if result[key] is not None and (type(result[key]) is not int or result[key] < 1):
            raise ValueError('Invalid zword.' + key)
    for key, low, high in [('tool_reply_bytes', 1024, 16000), ('max_context_bytes', 16384, 65536)]:
        if type(result[key]) is not int or not low <= result[key] <= high:
            raise ValueError('Invalid zword.' + key)
    return result


class Artifacts:
    """Keep full responses on disk; a page is bounded after JSON escaping."""
    def __init__(self, root, reply_bytes):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.reply_bytes = reply_bytes
        self.items = {}

    def add(self, kind, value):
        data = encoded(value)
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ZwordError('Zword artifact exceeds the storage limit')
        identifier = f'evidence-{len(self.items) + 1:04d}'
        path = self.root / (identifier + '.json')
        path.write_bytes(data)
        self.items[identifier] = {'artifact_id': identifier, 'kind': kind,
                                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
        atomic_json(self.root / 'index.json', list(self.items.values()))
        return identifier

    def page(self, identifier, offset=0, limit=None):
        if not isinstance(identifier, str) or identifier not in self.items:
            raise ValueError('Unknown analysis artifact')
        path = self.root / (identifier + '.json')
        if path.stat().st_size != self.items[identifier]['bytes']:
            raise ZwordError('Analysis artifact identity changed')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != self.items[identifier]['sha256']:
            raise ZwordError('Analysis artifact identity changed')
        if (type(offset) is not int or not 0 <= offset <= len(data) or
                offset < len(data) and 0x80 <= data[offset] <= 0xbf):
            raise ValueError('Invalid artifact byte offset')
        cap = self.reply_bytes if limit is None else min(self.reply_bytes, limit)
        if type(cap) is not int or cap < 512:
            raise ValueError('Invalid artifact page budget')
        size = min(cap, len(data) - offset)
        while True:
            text = data[offset:offset + size].decode('utf-8', errors='ignore')
            end = offset + len(text.encode('utf-8'))
            result = {'artifact_id': identifier, 'kind': self.items[identifier]['kind'],
                      'offset': offset, 'next_offset': end if end < len(data) else None,
                      'total_bytes': len(data), 'text': text}
            if len(encoded(result)) <= cap:
                if end == offset and offset < len(data):
                    raise ValueError('Artifact page budget is too small')
                return result
            size //= 2

    def read(self, identifier):
        if not isinstance(identifier, str) or identifier not in self.items:
            raise ValueError('Unknown analysis artifact')
        path = self.root / (identifier + '.json')
        if path.stat().st_size != self.items[identifier]['bytes']:
            raise ZwordError('Analysis artifact identity changed')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != self.items[identifier]['sha256']:
            raise ZwordError('Analysis artifact identity changed')
        return json.loads(data)

    def index(self):
        return [{'artifact_id': row['artifact_id'], 'kind': row['kind'], 'bytes': row['bytes']}
                for row in list(self.items.values())[-16:]]


def stage_inputs(folder, root, abi=None, crash=None):
    """Copy verified executables/DLLs only, excluding contracts and earlier fixes."""
    folder, root = Path(folder).resolve(), Path(root)
    info = json.loads((folder / 'metadata.json').read_text())
    entries = [(info['source_sha256'], info.get('executable', 'source.exe'), folder / 'source.exe')]
    modules = info.get('module_artifacts', [])
    if not isinstance(modules, list) or len(modules) > 32:
        raise ValueError('Invalid incident module list')
    for module in modules:
        checksum = module.get('sha256', '')
        if not isinstance(checksum, str) or not HASH.fullmatch(checksum):
            raise ValueError('Invalid incident module identity')
        path = folder / 'modules' / (checksum + '.dll')
        if path.is_file():
            entries.append((checksum, module['name'], path))
    root.mkdir(parents=True, exist_ok=False)
    staged = {}
    for checksum, name, path in entries:
        if not isinstance(checksum, str) or not HASH.fullmatch(checksum):
            raise ValueError('Invalid incident binary identity')
        if (not path.is_file() or not path.resolve().is_relative_to(folder) or
                path.stat().st_size > MAX_BINARY_BYTES or digest(path) != checksum):
            raise ValueError('Exact incident binary is unavailable or changed')
        # Preserve the real extension for Zword's format detection, never a path
        # supplied by the model or an unrestricted original installation directory.
        destination = root / (checksum + path.suffix)
        shutil.copyfile(path, destination)
        if digest(destination) != checksum:
            raise ValueError('Incident binary changed while staging')
        basename = PureWindowsPath(str(name)).name
        aliases = staged.get(checksum, {}).get('names', [])
        identity = PeImage(destination).identity()
        staged[checksum] = {'name': basename[:128], 'names': [*aliases, basename],
                            'path': destination, 'sha256': checksum,
                            'architecture': identity['architecture'], 'image_base': hex(identity['image_base']),
                            'image_features': {key: identity[key] for key in ('has_tls', 'has_clr')}}
    if abi is None:
        # A fault offset is a starting point, not a preselected repair function.
        candidates = (crash or {}).get('fault_module', {}).get('file_candidates', [])
        candidates = [row for row in candidates if row.get('sha256') in staged]
        selected = staged[candidates[0]['sha256']] if len(candidates) == 1 else staged[info['source_sha256']]
        hint = {'module_sha256': selected['sha256'], 'name': selected['name'],
                'image_features': selected['image_features'], 'role': 'investigation_start_only',
                'address': candidates[0]['decompiler_address'] if len(candidates) == 1 else None}
        if hint['address'] is None:
            hint['gap'] = 'No unique file-backed fault location; investigate incident modules without assuming an entry.'
        return staged, hint
    target = staged.get(abi['target_module_sha256'])
    if target is None:
        raise ValueError('ABI target is missing from the incident binaries')
    if abi['target_module'].casefold() not in [name.casefold() for name in target['names']]:
        raise ValueError('ABI target module name differs from the incident binary')
    prefix_length = len(abi['entry_prefix_hex']) // 2
    entry = inspect_entry(target['path'], rva=abi['target_rva'], prefix_length=prefix_length) if 'target_rva' in abi else (
        inspect_entry(target['path'], symbol=abi['target_symbol'], prefix_length=prefix_length))
    if (entry['architecture'] != abi['architecture'] or
            not entry['entry_prefix_hex'].startswith(abi['entry_prefix_hex'])):
        raise ValueError('ABI does not match the staged target')
    # Zword addresses are virtual addresses in the file's preferred image, while
    # the repair contract records an RVA. Read the image base without loading it.
    image = PeImage(target['path'])
    base = image.image_base
    target_hint = {'module_sha256': target['sha256'], 'name': abi['target_module'],
                   'image_features': {'has_tls': bool(image.directory(9)[1]), 'has_clr': bool(image.directory(14)[1])},
                   'address': hex(base + entry['target_rva'])}
    if abi.get('target_symbol'):
        target_hint['export'] = abi['target_symbol']
    return staged, target_hint


def tool_definitions(names, memory=False):
    selection = {'type': 'string', 'enum': names}
    def tool(name, description, properties, required):
        return {'type': 'function', 'function': {'name': name, 'description': description,
                'parameters': {'type': 'object', 'properties': properties,
                               'required': required, 'additionalProperties': False}}}
    definitions = [
        tool('zword_tool_schema', 'Read the current arguments for a Zword analysis tool. '
             'Results are saved and paged like other evidence.', {'tool': selection}, ['tool']),
        tool('zword_call', 'Call Zword on an incident binary. Get its schema first. '
               'module_sha256 defaults to the current investigation module; Mender supplies the file path. '
             'arguments contains native tool arguments, without path, binary_id or image.',
             {'tool': selection, 'module_sha256': {'type': 'string', 'pattern': '^[a-f0-9]{64}$'},
              'arguments': {'type': 'object'}}, ['tool', 'arguments']),
        tool('read_analysis_artifact', 'Read another byte page of a saved analysis result or schema. '
             'Use its next_offset. This byte offset is separate from Zword pseudocode line offsets.',
             {'artifact_id': {'type': 'string', 'pattern': '^evidence-[0-9]{4,}$'},
              'offset': {'type': 'integer', 'minimum': 0}}, ['artifact_id'])]
    if memory:
        definitions.append(tool('read_crash_memory', 'Read bounded captured bytes at a runtime virtual address. '
            'Use crash registers for a stack or object address. Does not unwind stacks or read live processes.',
            {'address': {'type': 'string', 'pattern': '^0x[0-9a-fA-F]{1,16}$'},
             'length': {'type': 'integer', 'minimum': 1, 'maximum': 4096}}, ['address']))
    return definitions


class Zword:
    def __init__(self, session, settings, root, modules, target, memory=None):
        self.session, self.settings, self.root = session, settings, Path(root)
        self.modules, self.target = modules, target
        self.artifacts = Artifacts(self.root / 'artifacts', settings['tool_reply_bytes'])
        self.schemas = {}
        self.calls = 0
        self.decompiled = False
        self.decompilations = []
        self.memory = memory
        self.tools = tool_definitions(settings['tools'], memory is not None)
        self.validators = {t['function']['name']: Draft202012Validator(t['function']['parameters'])
                           for t in self.tools}

    async def discover(self):
        cursor = None
        for _ in range(16):
            listing = await self.session.list_tools(cursor=cursor)
            for tool in listing.tools:
                if tool.name in self.settings['tools']:
                    schema = copy.deepcopy(tool.inputSchema)
                    properties = schema.get('properties', {})
                    if not ('path' in properties or 'binary_id' in properties):
                        raise ZwordError('Zword tool has no binary input: ' + tool.name)
                    self.schemas[tool.name] = schema
            if not listing.nextCursor:
                break
            if listing.nextCursor == cursor:
                raise ZwordError('Zword repeated a tool-list cursor')
            cursor = listing.nextCursor
        if set(self.settings['tools']) != set(self.schemas):
            raise ZwordError('Configured Zword tools are unavailable')
        atomic_json(self.root / 'tool-schemas.json', self.schemas)

    def arguments_schema(self, name):
        if name not in self.schemas:
            raise ValueError('Unknown configured Zword tool')
        schema = copy.deepcopy(self.schemas[name])
        for key in ('path', 'binary_id', 'image'):
            schema['properties'].pop(key, None)
        schema['required'] = [key for key in schema.get('required', [])
                              if key not in ('path', 'binary_id', 'image')]
        schema['additionalProperties'] = False
        return schema

    async def dispatch(self, name, arguments, page_bytes=None):
        validator = self.validators.get(name)
        if validator is None or not validator.is_valid(arguments):
            raise ValueError('Invalid analysis tool or arguments')
        if name == 'read_analysis_artifact':
            return self.artifacts.page(arguments['artifact_id'], arguments.get('offset', 0), page_bytes)
        if name == 'read_crash_memory':
            body = self.memory.read(arguments['address'], arguments.get('length', 128))
            artifact = self.artifacts.add('crash_memory', {'is_error': False, 'result': body})
            return self.artifacts.page(artifact, limit=page_bytes)
        native = arguments['tool']
        if name == 'zword_tool_schema':
            artifact = self.artifacts.add('schema:' + native, self.arguments_schema(native))
            return self.artifacts.page(artifact, limit=page_bytes)
        supplied = arguments['arguments']
        if not Draft202012Validator(self.arguments_schema(native)).is_valid(supplied):
            raise ValueError('Arguments do not match the Zword tool schema')
        checksum = arguments.get('module_sha256', self.target['module_sha256'])
        if checksum not in self.modules:
            raise ValueError('Binary is not part of this incident')
        binary = self.modules[checksum]['path']
        if digest(binary) != checksum:
            raise ZwordError('Staged incident binary changed')
        actual = dict(supplied)
        properties = self.schemas[native]['properties']
        actual['path' if 'path' in properties else 'binary_id'] = str(binary)
        # Server paging controls reduce transport volume. The artifact layer also
        # bounds model-facing output when a tool has no native size control.
        for key, cap in [('max_bytes', 6000), ('max_reply_bytes', 16000), ('decompile_bytes', 3000)]:
            if key in properties:
                actual[key] = min(actual.get(key) or cap, cap)
        if 'detail' in properties and not actual.get('detail'):
            actual['detail'] = 'brief'
        if not Draft202012Validator(self.schemas[native]).is_valid(actual):
            raise ValueError('Bound arguments do not match the Zword tool schema')
        self.calls += 1
        started = time.monotonic()
        request = {'tool': native, 'arguments': actual, 'module_sha256': checksum}
        receipt = {**request, 'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        call_path = self.root / 'calls' / f'{self.calls:04d}.json'
        observation = {'tool': native, 'module_sha256': checksum,
                       'address': supplied.get('address'), 'receipt_path': str(call_path)}
        emit('decompiler.call.started', component='zword', **observation)
        try:
            response = await self.session.call_tool(native, actual)
            raw = response.model_dump(mode='json', exclude_none=True)
            if len(encoded(raw)) > MAX_ARTIFACT_BYTES:
                raise ZwordError('Zword response exceeds the storage limit')
            receipt['response'] = raw
            body = response.structuredContent
            if body is None:
                text = '\n'.join(block.text for block in response.content if block.type == 'text')
                try:
                    body = json.loads(text)
                except ValueError:
                    body = {'text': text}
            if isinstance(body, dict) and body.get('binary_id') not in (None, checksum):
                raise ZwordError('Zword returned evidence for a different binary')
            successful = not response.isError and isinstance(body, dict) and not body.get('error')
            resolved = None
            if (native == 'decompile' and successful and
                    body.get('status') not in ('preparing', 'failed', 'unsupported', 'unavailable', 'reply_budget_too_small') and
                    body.get('analysis_status') not in ('failed', 'unsupported', 'unavailable') and
                    (body.get('pseudocode') or body.get('lines'))):
                # A caller or neighbouring function cannot satisfy the target
                # evidence requirement. Zword reports the resolved function VA.
                address = body.get('address')
                try:
                    resolved = int(address, 0) if isinstance(address, str) else address
                except ValueError:
                    resolved = None
                if (self.target.get('address') is not None and checksum == self.target['module_sha256'] and
                        resolved == int(self.target['address'], 16)):
                    self.decompiled = True
            artifact = self.artifacts.add(native, {'module_sha256': checksum,
                                                   'is_error': bool(response.isError), 'result': body})
            receipt['artifact_id'] = artifact
            if type(resolved) is int and 0 <= resolved < 2**64:
                self.decompilations.append({'module_sha256': checksum, 'address': resolved,
                    'artifact_id': artifact, 'analysis_status': body.get('analysis_status'),
                    'complete_text': body.get('complete_text') is True})
            emit('decompiler.call.completed', component='zword', **observation,
                 artifact_id=artifact, is_error=bool(response.isError),
                 status=body.get('status') if isinstance(body, dict) else None,
                 resolved_address=hex(resolved) if type(resolved) is int else None,
                 target_decompiled=self.decompiled,
                 seconds=round(time.monotonic()-started, 6))
            return self.artifacts.page(artifact, limit=page_bytes)
        except Exception as error:
            emit('decompiler.call.failed', component='zword', **observation,
                 error_type=type(error).__name__)
            receipt['error'] = {'type': type(error).__name__, 'message': str(error)[:512]}
            raise
        finally:
            receipt['seconds'] = round(time.monotonic() - started, 6)
            atomic_json(call_path, receipt)


@asynccontextmanager
async def open_zword(settings, folder, root, abi=None, crash=None):
    root = Path(root)
    memory = None
    try:
        modules, target = stage_inputs(folder, root / 'inputs', abi, crash)
        if crash and crash.get('dump_sha256'):
            memory = DumpMemory(Path(folder)/'crash.dmp', crash['dump_sha256'])
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ZwordError('Cannot prepare Zword evidence: ' + str(error)[:512]) from error
    command = settings['command']
    params = StdioServerParameters(command=command[0], args=[*command[1:],
        '--store', str(root / 'store'), '--import-root', str(root / 'inputs')])
    ready = False
    try:
        with (root / 'server.log').open('w', encoding='utf-8') as log:
            async with stdio_client(params, errlog=log) as (reader, writer):
                timeout = settings['call_timeout_seconds']
                async with ClientSession(reader, writer,
                        read_timeout_seconds=timedelta(seconds=timeout) if timeout is not None else None) as session:
                    info = await session.initialize()
                    atomic_json(root / 'server.json', info.model_dump(mode='json', exclude_none=True))
                    bridge = Zword(session, settings, root, modules, target, memory)
                    await bridge.discover()
                    ready = True
                    yield bridge
    except Exception as error:
        if not ready:
            raise ZwordError('Cannot initialize Zword MCP: ' + str(error)[:512]) from error
        raise
    finally:
        if memory is not None: memory.close()
