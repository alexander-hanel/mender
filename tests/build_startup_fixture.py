from pathlib import Path
from controller.mcp import IncidentWork
from controller.pe import inspect_entry
from controller.server import atomic_json
import shutil
import os
project=Path(__file__).resolve().parents[1]
root=project/'build/noncooperating-work'
case=root/'incidents'/'division'
exe=project/'build/noncooperating.exe'
entry=inspect_entry(exe,symbol='quotient')
abi={**entry,'architecture':'intel64','calling_convention':'win64','return_type':'i32','argument_types':['i32','i32'],'target_module':exe.name,'variadic':False}
atomic_json(case/'metadata.json',{'incident_id':'division','sample_id':'division','executable':exe.name,'source_sha256':entry['target_module_sha256']})
shutil.copyfile(exe,case/'source.exe')
work=IncidentWork(root,None,'clang-cl',mingw_x64=os.environ.get('MENDER_MINGW_X64','x86_64-w64-mingw32-gcc'), build_backend='linux')
source='''int MenderPatchPrepare(void) { return 1; }
int MENDER_TARGET_CALL MenderRepair(int value, int divisor) {
    if (divisor == 0) return 0;
    if (value == (-2147483647 - 1) && divisor == -1) return 2147483647;
    return value / divisor;
}
'''
work.record_analysis('division','Division faults for zero or signed overflow','Defined zero and saturation results','Policy specified by test contract',shim_source=source,abi=abi)
result=work.build_shim('division',mode='inline')
shutil.copyfile(result['shim_path'],project/'build/noncooperating-repair.dll')
print(result)

contract={'version':1,'source_sha256':entry['target_module_sha256'],'abi':abi,'cases':[
 {'id':'zero','role':'crash','args':['42','0'],'baseline_exit':-1073741676,'expected_exit':0,'expected_stdout':'0','repetitions':2},
 {'id':'positive','role':'regression','args':['42','7'],'expected_exit':0,'expected_stdout':'6','repetitions':2},
 {'id':'negative','role':'regression','args':['42','-7'],'expected_exit':0,'expected_stdout':'-6','repetitions':2},
 {'id':'overflow','role':'hang','timeout_seconds':3,'args':['-2147483648','-1'],'baseline_exit':124,'expected_exit':0,'expected_stdout':'2147483647','repetitions':2}]}
atomic_json(root/'contracts/division.json',contract)
shutil.copyfile(root/'contracts/division.json',project/'build/noncooperating-contract.json')
work.record_analysis('division','Division faults','Incorrect blanket zero result','Negative test',shim_source='int MenderPatchPrepare(void){return 1;} int MENDER_TARGET_CALL MenderRepair(int value,int divisor){(void)value;(void)divisor;return 0;}',abi=abi)
bad=work.build_shim('division',mode='inline')
shutil.copyfile(bad['shim_path'],project/'build/noncooperating-bad.dll')
