import copy
import tempfile
import unittest
from pathlib import Path
from controller.policy import assess_source, validate_suite
from controller.server import atomic_json
from controller.build_worker import compile_source
from tests.release_fixture import prepare_release


class RepairPolicyTests(unittest.TestCase):
    def test_complexity_and_unwind_deferrals_are_explained(self):
        simple='int MenderRepair(int x,int y){if(!y)return 0;return x/y;}'
        self.assertTrue(assess_source(simple)['automatic_eligible'])
        complex_source=simple+'\nvoid expensive(void){'+('while(1){}'*4)+'}'
        self.assertIn('complexity_limit',assess_source(complex_source)['defer_reasons'])
        self.assertIn('original_trampoline_needs_unwind_review',
                      assess_source('return MenderOriginal(x);')['defer_reasons'])

    def test_claimed_success_cannot_override_observed_wrong_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);case=root/'incidents/case'
            atomic_json(case/'metadata.json',{'sample_id':'sample','source_sha256':'a'*64})
            atomic_json(case/'analysis.json',{'source_sha256':'a'*64})
            shim=root/'shim.dll';shim.write_bytes(b'candidate')
            receipt=prepare_release(root,'case',shim,{'patch_id':'b'*64})
            validate_suite(root,'sample','a'*64,receipt)
            bad=copy.deepcopy(receipt)
            bad['suite']['cases'][1]['observations'][1]['output_sha256']='0'*64
            with self.assertRaisesRegex(ValueError,'output differs'):
                validate_suite(root,'sample','a'*64,bad)
            bad=copy.deepcopy(receipt)
            bad['suite']['cases'][0]['observations'][1]['timed_out']=True
            with self.assertRaisesRegex(ValueError,'contradicts'):
                validate_suite(root,'sample','a'*64,bad)
            bad=copy.deepcopy(receipt)
            bad['suite']['cases'][1]['observations'][1]['capture_complete']=False
            with self.assertRaisesRegex(ValueError,'truncated'):
                validate_suite(root,'sample','a'*64,bad)

    def test_compiler_cannot_read_outside_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);job=root/'job';job.mkdir()
            private=root/'unrelated.txt';private.write_text('unrelated-data')
            code,log=compile_source(['/usr/bin/cat',str(private)],job)
            self.assertNotEqual(code,0)
            self.assertNotIn('unrelated-data',log)
