import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from controller.build_worker import compile_on_windows
from controller.windows_build import read_request
from controller.abi import abi_header
from controller.server import atomic_json


class WindowsBuilderTests(unittest.TestCase):
    def test_request_binds_abi_header_and_architecture(self):
        abi={'architecture':'intel64','calling_convention':'win64','return_type':'i32','argument_types':['i32'],
             'target_module':'example.exe','target_module_sha256':'a'*64,'entry_prefix_hex':'9090909090',
             'target_rva':4096,'variadic':False}
        request={'version':1,'architecture':'intel64','mode':'inline','source':'int fix(int x){return x;}',
                 'abi':abi,'abi_header_sha256':hashlib.sha256(abi_header(abi).encode()).hexdigest()}
        with tempfile.TemporaryDirectory() as temporary:
            path=Path(temporary)/'request.json';atomic_json(path,request)
            self.assertEqual(read_request(path)[0]['architecture'],'intel64')
            request['architecture']='ia32';atomic_json(path,request)
            with self.assertRaisesRegex(ValueError,'architecture differs'): read_request(path)
            request['architecture']='intel64';request['abi_header_sha256']='b'*64;atomic_json(path,request)
            with self.assertRaisesRegex(ValueError,'header differs'): read_request(path)

    def test_transport_rejects_mismatched_request_and_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);job=root/'job';job.mkdir()
            script=root/'worker.py'
            script.write_text('''import hashlib,json,pathlib,sys
request=pathlib.Path(sys.argv[1]);output=pathlib.Path(sys.argv[2]);value=json.loads(request.read_text())
data=bytearray(512);data[:2]=b'MZ';data[60:64]=(64).to_bytes(4,'little');data[64:68]=b'PE\\0\\0'
data[68:70]=(0x8664 if sys.argv[3]!='wrong-arch' else 0x14c).to_bytes(2,'little');data[86:88]=(0x2000).to_bytes(2,'little')
(output/'shim.dll').write_bytes(data)
receipt={'status':'built','request_sha256':hashlib.sha256(request.read_bytes()).hexdigest() if sys.argv[3]!='wrong-request' else '0'*64,
'dll_sha256':hashlib.sha256(data).hexdigest(),'source_sha256':hashlib.sha256(value['source'].encode()).hexdigest(),
'architecture':'intel64','isolation':'windows-job-vm' if sys.argv[3]=='wrong-isolation' else 'windows-appcontainer-job'}
(output/'result.json').write_text(json.dumps(receipt))
''')
            config=root/'config.json';request={'version':1,'architecture':'intel64','mode':'standard','source':'test'}
            for mode, expected in [('wrong-request','does not match'),('wrong-arch','invalid target PE'),
                                   ('wrong-isolation','artifact identity differs'),('valid',None)]:
                atomic_json(config,{'command':[sys.executable,str(script),'{request}','{output}',mode],
                                    'isolation':'windows-appcontainer-job'})
                if expected:
                    with self.assertRaisesRegex(ValueError,expected):compile_on_windows(request,job,config)
                    self.assertFalse((job/'shim.dll').exists())
                else:
                    compile_on_windows(request,job,config)
                    self.assertTrue((job/'build-receipt.json').exists())

    def test_windows_default_requires_explicit_configuration(self):
        with self.assertRaisesRegex(ValueError,'Configure --build-config'):
            compile_on_windows({},'.',None)
