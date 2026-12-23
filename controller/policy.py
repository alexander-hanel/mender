"""Release gates shared by compilation, publication and agent completion.

Complexity is a conservative triage metric, not a proof of program semantics.
Acceptance contracts are operator provisioned, outside the agent MCP interface.
"""
import hashlib
import json
import math
import re
from pathlib import Path

DEFAULTS = {"max_complexity": 30, "max_tokens": 800}


def load_policy(root):
    path = Path(root) / "repair-policy.json"
    value = {**DEFAULTS, **(json.loads(path.read_text()) if path.is_file() else {})}
    if set(value) != set(DEFAULTS) or any(type(value[k]) is not int or not 1 <= value[k] <= 10000 for k in value):
        raise ValueError("Invalid repair policy")
    return value


def assess_source(source, abi=None, policy=None):
    policy = policy or DEFAULTS
    # Remove comments and literals before counting; their words are not C logic.
    text = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', ' ', source, flags=re.S)
    tokens = re.findall(r'[A-Za-z_]\w*|\d+|[^\s]', text)
    branches = len(re.findall(r'\b(?:if|case)\b|\?|&&|\|\|', text))
    loops = len(re.findall(r'\b(?:for|while|do|goto)\b', text))
    reasons = []
    checks = {
        "original_trampoline_needs_unwind_review": r'\bMenderOriginal\b',
        "memory_ownership_change": r'\b(?:malloc|calloc|realloc|free|HeapAlloc|HeapFree|VirtualAlloc|VirtualFree)\b',
        "thread_or_lock_change": r'\b(?:CreateThread|CreateRemoteThread|EnterCriticalSection|AcquireSRWLockExclusive|WaitForSingleObject)\b',
        "persistent_or_external_side_effect": r'\b(?:WriteFile|DeleteFile\w*|RegSetValue\w*|send|connect|system|CreateProcess\w*)\b',
        "exception_or_nonlocal_control": r'\b(?:setjmp|longjmp|RaiseException|__try|__except)\b',
    }
    for reason, pattern in checks.items():
        if re.search(pattern, text): reasons.append(reason)
    if abi and abi.get("architecture") != "intel64": reasons.append("architecture_not_runtime_validated")
    score = math.ceil(len(tokens) / 40) + branches * 3 + loops * 15
    if len(tokens) > policy["max_tokens"]: reasons.append("token_limit")
    if score > policy["max_complexity"]: reasons.append("complexity_limit")
    return {"version": 1, "score": score, "token_count": len(tokens), "branches": branches,
            "loops": loops, "threshold": policy["max_complexity"],
            "automatic_eligible": not reasons, "defer_reasons": reasons}


def contract_for(root, sample, source_sha256):
    path = Path(root) / "contracts" / (sample + ".json")
    if not path.is_file(): raise ValueError("Independent acceptance contract is missing")
    data = path.read_bytes()
    if len(data) > 65536: raise ValueError("Acceptance contract is too large")
    contract = json.loads(data)
    cases = contract.get("cases", [])
    if (contract.get("version") != 1 or contract.get("source_sha256") != source_sha256 or
            not isinstance(cases, list) or not 3 <= len(cases) <= 64):
        raise ValueError("Invalid acceptance contract binding or cases")
    identifiers = set()
    for case in cases:
        if (not isinstance(case, dict) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', case.get('id', '')) or
                case['id'] in identifiers or case.get('role') not in ('crash', 'hang', 'regression') or
                type(case.get('repetitions')) is not int or not 2 <= case['repetitions'] <= 20 or
                not isinstance(case.get('args'), list) or not all(isinstance(a, str) for a in case['args']) or
                type(case.get('expected_exit')) is not int or not isinstance(case.get('expected_stdout'), str)):
            raise ValueError("Invalid acceptance case")
        if case['role'] != 'regression' and (type(case.get('baseline_exit')) is not int or case['baseline_exit'] == case['expected_exit']):
            raise ValueError("Crash case needs a distinct baseline exit")
        files = case.get('files', {})
        if not isinstance(files, dict) or len(files) > 16 or any(
                not isinstance(name, str) or not name or len(name) > 240 or ':' in name or
                name.startswith(('/', '\\')) or '..' in re.split(r'[/\\]', name) or
                not isinstance(checksum, str) or not re.fullmatch(r'[a-f0-9]{64}', checksum)
                for name, checksum in files.items()):
            raise ValueError("Invalid expected output files")
        identifiers.add(case['id'])
    if sum(c['repetitions'] + 1 for c in cases) > 128:
        raise ValueError("Acceptance run budget exceeded")
    if sum(c['role'] == 'regression' for c in cases) < 2 or not any(c['role'] in ('crash','hang') for c in cases):
        raise ValueError("Acceptance requires a crash reproducer and two regressions")
    return contract, hashlib.sha256(data).hexdigest()


def validate_suite(root, sample, source_sha256, receipt):
    contract, expected = contract_for(root, sample, source_sha256)
    suite = receipt.get('suite', {})
    if suite.get('contract_sha256') != expected:
        raise ValueError("Validation used a different acceptance contract")
    rows = suite.get('cases', [])
    if not isinstance(rows, list) or len(rows) != len(contract['cases']):
        raise ValueError("Incomplete acceptance results")
    indexed = {row.get('id'): row for row in rows if isinstance(row, dict)}
    for case in contract['cases']:
        row = indexed.get(case['id'], {})
        if (row.get('passed') is not True or row.get('attempts') != case['repetitions'] or
                row.get('baseline_passed') is not True):
            raise ValueError("Acceptance case failed or baseline was not checked: " + case['id'])
        observations = row.get('observations', [])
        if len(observations) != case['repetitions'] + 1:
            raise ValueError("Missing per-run acceptance observations")
        for attempt, observation in enumerate(observations):
            baseline = attempt == 0
            if observation.get('capture_complete') is not True:
                raise ValueError('Acceptance console capture was missing or truncated')
            expected_exit = case['baseline_exit'] if baseline and case['role'] != 'regression' else case['expected_exit']
            if (observation.get('attempt') != attempt or observation.get('exit_code') != expected_exit or
                    observation.get('timed_out') is not (baseline and case['role'] == 'hang')):
                raise ValueError("Acceptance observation contradicts the contract")
            if not baseline or case['role'] == 'regression':
                expected_output = hashlib.sha256(case['expected_stdout'].encode('utf-8')).hexdigest()
                if observation.get('output_sha256') != expected_output:
                    raise ValueError("Acceptance output differs from the contract")
                if any(observation.get('files', {}).get(name) != checksum
                       for name, checksum in case.get('files', {}).items()):
                    raise ValueError("Acceptance output file differs from the contract")
    return expected


def release_gate(root, sample, source_sha256, analysis, source, receipt):
    assessment = assess_source(source, analysis.get('abi'), load_policy(root))
    if not assessment['automatic_eligible']:
        raise ValueError("Repair deferred: " + ', '.join(assessment['defer_reasons']))
    contract, _ = contract_for(root, sample, source_sha256)
    # A separate owner-defined signature must match the signature used to compile.
    if not contract.get('abi') or contract['abi'] != analysis.get('abi'):
        raise ValueError("ABI has not been independently bound to the acceptance contract")
    validate_suite(root, sample, source_sha256, receipt)
    return assessment
