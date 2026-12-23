"""Record timed calls to the actual Zword stdio MCP server, without an LLM proxy."""
import argparse
import datetime
import hashlib
import json
import queue
import subprocess
import threading
import time
from pathlib import Path


def utc(): return datetime.datetime.now(datetime.timezone.utc).isoformat()


class Client:
    def __init__(self, executable, root, output):
        self.output=output; self.sequence=0; self.messages=queue.Queue()
        self.log=(output/'server.log').open('wb')
        self.process=subprocess.Popen([executable,'--store',str(output/'store'),'--import-root',str(root)],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.log,text=True,encoding='utf-8')
        def reader():
            for line in self.process.stdout:
                try:self.messages.put(json.loads(line))
                except ValueError:self.messages.put({'invalid_response':line[:1000]})
            self.messages.put({'closed':True})
        threading.Thread(target=reader,daemon=True).start()
        result=self.request('initialize',{'protocolVersion':'2024-11-05','capabilities':{},
            'clientInfo':{'name':'mender-repair-evaluation','version':'1'}})
        (output/'initialize.json').write_text(json.dumps(result,indent=2))
        self.send({'jsonrpc':'2.0','method':'notifications/initialized'})
    def send(self,message):
        self.process.stdin.write(json.dumps(message)+'\n');self.process.stdin.flush()
    def request(self,method,params,timeout=90):
        self.sequence+=1;identifier=self.sequence
        request={'jsonrpc':'2.0','id':identifier,'method':method,'params':params}
        started=utc();timer=time.monotonic();self.send(request)
        deadline=time.monotonic()+timeout
        while True:
            item=self.messages.get(timeout=max(.1,deadline-time.monotonic()))
            if item.get('closed'):raise RuntimeError('MCP server closed')
            if item.get('id')==identifier:break
            if time.monotonic()>=deadline:raise TimeoutError('MCP request timed out')
        record={'request':request,'response':item,'started_utc':started,'finished_utc':utc(),
                'seconds':round(time.monotonic()-timer,6)}
        with (self.output/'calls.jsonl').open('a',encoding='utf-8') as log:log.write(json.dumps(record)+'\n')
        if 'error' in item:raise ValueError(str(item['error']))
        return item['result']
    def close(self):
        self.process.stdin.close()
        try:self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:self.process.kill();self.process.wait()
        self.log.close()


def main():
    p=argparse.ArgumentParser()
    for name in ('server','package','catalog','output'):p.add_argument('--'+name,required=True)
    args=p.parse_args();root=Path(args.package).resolve();out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=True)
    client=Client(args.server,root,out)
    try:
        listing=client.request('tools/list',{})
        (out/'tools.json').write_text(json.dumps(listing,indent=2))
        tool=next(t for t in listing['tools'] if t['name']=='decompile')
        properties=tool['inputSchema']['properties'];catalog=json.loads(Path(args.catalog).read_text())
        for arch in ('intel64','ia32'):
            for bug in catalog['bugs']:
                sample=arch+'-'+bug['id'];contract=json.loads((root/'contracts'/(sample+'.json')).read_text())
                binary=root/'apps'/sample/contract['abi']['target_module']
                entries=[];started=utc();timer=time.monotonic()
                for function in bug['evidence_functions']:
                    arguments={('path' if 'path' in properties else 'target'):str(binary)}
                    if 'export' in properties:
                        arguments['export']=('_'+function+'@4') if arch=='ia32' and function in ('async_reader','lock_worker') else function
                    else:arguments['name' if 'name' in properties else 'function']=function
                    if 'max_bytes' in properties:arguments['max_bytes']=6500
                    if 'offset' in properties:arguments['offset']=0
                    if 'instruction_limit' in properties:arguments['instruction_limit']=32
                    if 'max_reply_bytes' in properties:arguments['max_reply_bytes']=16000
                    try:
                        response=client.request('tools/call',{'name':'decompile','arguments':arguments})
                        blocks=[b['text'] for b in response.get('content',[]) if b.get('type')=='text']
                        value=json.loads('\n'.join(blocks)) if blocks else response.get('structuredContent',{})
                        entries.append({'function':function,'is_error':response.get('isError',False),'result':value})
                    except (ValueError,RuntimeError,queue.Empty,TimeoutError) as error:
                        entries.append({'function':function,'error':str(error)[:1000]})
                record={'sample_id':sample,'source_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
                        'transport':'mcp-stdio','started_utc':started,'finished_utc':utc(),
                        'seconds':round(time.monotonic()-timer,6),'entries':entries}
                (out/(sample+'.json')).write_text(json.dumps(record,indent=2),encoding='utf-8')
                print(json.dumps({'sample':sample,'decompile_seconds':record['seconds'],
                                  'statuses':[e.get('result',{}).get('analysis_status',e.get('error','unknown')) for e in entries]}),flush=True)
    finally:client.close()


if __name__=='__main__':main()
