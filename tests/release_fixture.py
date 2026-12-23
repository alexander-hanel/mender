"""Synthetic acceptance evidence for controller protocol unit tests only."""
import json
import hashlib
from controller.server import atomic_json, digest
from controller.policy import contract_for


def prepare_release(root, incident, shim, receipt=None):
    folder=root/'incidents'/incident
    info=json.loads((folder/'metadata.json').read_text())
    candidate=folder/'candidates'/digest(shim)
    candidate.mkdir(parents=True,exist_ok=True)
    path=candidate/'analysis.json'
    analysis=json.loads((path if path.is_file() else folder/'analysis.json').read_text())
    abi=analysis.get('abi') or {'architecture':'intel64','calling_convention':'win64',
        'return_type':'i32','argument_types':[],'target_module':'sample.exe',
        'target_module_sha256':info['source_sha256'],'target_rva':4096,
        'entry_prefix_hex':'9090909090','variadic':False}
    analysis['abi']=abi
    source=candidate/'shim.c'
    if not source.is_file():source.write_text('int fix(void){return 0;}')
    analysis['shim_source_sha256']=digest(source)
    atomic_json(path,analysis)
    contract={'version':1,'source_sha256':info['source_sha256'],'abi':abi,'cases':[
        {'id':'crash','role':'crash','repetitions':2,'args':[],'baseline_exit':1,'expected_exit':0,'expected_stdout':'0'},
        {'id':'positive','role':'regression','repetitions':2,'args':[],'expected_exit':0,'expected_stdout':'6'},
        {'id':'negative','role':'regression','repetitions':2,'args':[],'expected_exit':0,'expected_stdout':'-6'}]}
    atomic_json(root/'contracts'/(info['sample_id']+'.json'),contract)
    _,checksum=contract_for(root,info['sample_id'],info['source_sha256'])
    if receipt is None:receipt=json.loads((folder/'validation.json').read_text())
    receipt['suite']={'contract_sha256':checksum,'cases':[
        {'id':case['id'],'passed':True,'baseline_passed':True,'attempts':2,'observations':[{'attempt':i,'exit_code':case.get('baseline_exit',0) if i==0 else 0,'timed_out':False,'capture_complete':True,'output_sha256':hashlib.sha256(case['expected_stdout'].encode()).hexdigest()} for i in range(3)]} for case in contract['cases']]}
    atomic_json(folder/'validation.json',receipt)
    return receipt
