import unittest

from controller.abi import abi_header, validate_abi, repair_export


class AbiContractTests(unittest.TestCase):
    def test_unicode_module_and_x86_export_decoration(self):
        abi={'architecture':'ia32','calling_convention':'stdcall','return_type':'i32',
             'argument_types':['pointer','u64','double','i8'],'target_module':'測試 App.dll',
             'target_rva':4096,'target_module_sha256':'a'*64,'entry_prefix_hex':'9090909090','variadic':False}
        self.assertIn('MENDER_TARGET_MODULE_W L"\\u6e2c\\u8a66 App.dll"',abi_header(abi))
        self.assertEqual(repair_export(abi),'/EXPORT:MenderRepair=_MenderRepair@24')
        abi['calling_convention']='fastcall'
        self.assertEqual(repair_export(abi),'/EXPORT:MenderRepair=@MenderRepair@24')
        abi['calling_convention']='cdecl'
        self.assertEqual(repair_export(abi),'/EXPORT:MenderRepair')
        for name in ['../x.dll','C:\\x.dll','x.dll.','x.dll ', 'x".dll']:
            with self.subTest(name=name),self.assertRaises(ValueError): validate_abi({**abi,'target_module':name})

    def test_thiscall_uses_a_c_compatible_ecx_adapter(self):
        abi={'architecture':'ia32','calling_convention':'thiscall','return_type':'i32',
             'argument_types':['pointer','i32'],'target_module':'app.dll','target_rva':4096,
             'target_module_sha256':'a'*64,'entry_prefix_hex':'9090909090','variadic':False}
        header=abi_header(abi)
        self.assertIn('MENDER_TARGET_CALL __cdecl',header)
        self.assertIn('__fastcall MenderAbiEntry(void *self, void *unused_edx, int32_t arg1)',header)
        self.assertIn('return MenderRepair(self, arg1);',header)
        self.assertIn('typedef void *MenderTargetFunction;',header)
        self.assertEqual(repair_export(abi),'/EXPORT:MenderRepair=@MenderAbiEntry@12')
        abi['return_type']='void'
        self.assertNotIn('return MenderRepair',abi_header(abi))

    def test_win64_and_x86_conventions(self):
        contract = {"architecture": "intel64", "calling_convention": "win64",
                    "return_type": "i32", "argument_types": ["i32", "pointer"],
                    "target_module": "sample.exe", "target_rva": 4096,
                    "target_module_sha256": "a" * 64, "entry_prefix_hex": "554889e590",
                    "variadic": False}
        self.assertIn("__cdecl *MenderTargetFunction)(int32_t, void *)", abi_header(contract))
        self.assertIn("#define MENDER_TARGET_RVA 0x1000ULL", abi_header(contract))
        contract.update(architecture="ia32", calling_convention="stdcall")
        self.assertIn("__stdcall *MenderTargetFunction", abi_header(contract))
        del contract["target_rva"]
        contract["target_symbol"] = "calculate"
        self.assertIn('#define MENDER_TARGET_SYMBOL "calculate"', abi_header(contract))
        contract["calling_convention"] = "win64"
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            validate_abi(contract)

    def test_variadic_and_missing_target_are_rejected(self):
        contract = {"architecture": "intel64", "calling_convention": "win64",
                    "return_type": "i32", "argument_types": ["i32"],
                    "target_module": "sample.exe", "target_symbol": "calculate",
                    "target_module_sha256": "a" * 64, "entry_prefix_hex": "554889e590",
                    "variadic": True}
        with self.assertRaisesRegex(ValueError, "Unsupported"):
            validate_abi(contract)
        contract["variadic"] = False
        del contract["target_symbol"]
        with self.assertRaisesRegex(ValueError, "explicit ABI"):
            validate_abi(contract)


if __name__ == "__main__":
    unittest.main()
