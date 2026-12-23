import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from controller import events
from controller.mcp import IncidentWork
from controller.model_agent import model_reply
from tests.test_zword import incident, settings, model_server, tool, final, REPAIR


class LifecycleTests(unittest.TestCase):
    def test_nested_async_model_and_decompiler_events_share_run_and_prove_generation(self):
        replies=[tool('zword_call',{'tool':'decompile','arguments':{'address':'0x140001000'}}),final(REPAIR)]
        with tempfile.TemporaryDirectory() as tmp, model_server(replies) as (url,_):
            root=Path(tmp);folder,payload=incident(root)
            with events.session(folder,'a'*32):
                response=model_reply(settings(url),payload,folder=folder,trace=root/'trace')
                IncidentWork(root,None,'unused').record_analysis('case',**response,abi=payload['abi'])
            rows=[json.loads(s) for s in (folder/'events.jsonl').read_text().splitlines()]
            names=[r['event'] for r in rows]
            self.assertLess(names.index('decompiler.call.completed'),names.index('patch.source.generated'))
            self.assertLess(names.index('patch.source.generated'),names.index('patch.source.recorded'))
            self.assertTrue(all(r['run_id']=='a'*32 for r in rows))
            self.assertTrue(next(r for r in rows if r['event']=='decompiler.call.completed')['details']['target_decompiled'])
            self.assertNotIn(REPAIR['shim_source'],(folder/'events.jsonl').read_text())

    def test_recompiling_saved_source_does_not_claim_model_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);folder,payload=incident(root);worker=IncidentWork(root,None,'unused')
            worker.record_analysis('case',**REPAIR,abi=payload['abi'])
            with patch.object(worker,'_build_shim',return_value={'shim_sha256':'b'*64,'shim_path':'saved.dll'}):
                worker.build_shim('case',mode='inline')
            names=[json.loads(s)['event'] for s in (folder/'events.jsonl').read_text().splitlines()]
            self.assertIn('patch.compile.completed',names)
            self.assertNotIn('patch.source.generated',names)
            self.assertNotIn('decompiler.call.completed',names)

    def test_deferred_analysis_does_not_claim_generation(self):
        with tempfile.TemporaryDirectory() as tmp, model_server([final({'defer_reason':'Need callers'})]) as (url,_):
            root=Path(tmp);folder,payload=incident(root)
            model_reply(settings(url),payload,folder=folder,trace=root/'trace')
            names=[json.loads(s)['event'] for s in (folder/'events.jsonl').read_text().splitlines()]
            self.assertIn('analysis.deferred',names);self.assertNotIn('patch.source.generated',names)

    def test_paging_and_partial_append_preserve_cursor(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with events.session(root):
                for n in range(5):events.emit('step',number=n)
            first=events.page(root,limit=2)
            second=events.page(root,first['next_offset'],limit=3)
            self.assertEqual([r['details']['number'] for r in first['events']+second['events']],list(range(5)))
            self.assertTrue(second['at_end'])
            with (root/'events.jsonl').open('ab') as f:f.write(b'{"event":')
            pending=events.page(root,second['next_offset'])
            self.assertEqual(pending['next_offset'],second['next_offset']);self.assertFalse(pending['at_end'])
            with self.assertRaises(ValueError):events.page(root,1)

    def test_large_record_stays_available_without_blocking_next_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with events.session(root):events.emit('large',text='x'*10000);events.emit('next')
            first=events.page(root,max_bytes=500)
            self.assertTrue(first['events'][0]['details_omitted'])
            self.assertEqual(events.page(root,first['next_offset'])['events'][0]['event'],'next')

    def test_io_failure_does_not_interrupt_repair(self):
        with tempfile.TemporaryDirectory() as tmp,events.session(tmp),patch('controller.events.os.open',side_effect=OSError('disk full')):
            with self.assertLogs('controller.events',level='WARNING'):
                self.assertFalse(events.emit('patch.installed'))
