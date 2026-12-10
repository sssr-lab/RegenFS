import test from 'node:test';
import assert from 'node:assert/strict';
import {projectSdkEvent, SDK_PROGRESS_CONTRACT} from '../dist/sdk-progress.js';

const partial = (text='prefix') => ({role:'assistant',content:[{type:'text',text}],api:'openai-completions',provider:'fixture',model:'fixture-model',usage:{input:0,output:0,cacheRead:0,cacheWrite:0,totalTokens:0,cost:{input:0,output:0,cacheRead:0,cacheWrite:0,total:0}},stopReason:'pending',timestamp:1});
const update = (type, fields={}, snapshot=partial()) => ({type:'message_update',message:{...snapshot},assistantMessageEvent:{type,contentIndex:0,...fields,partial:snapshot}});

test('nine exact pinned update schemas retain progress fields and never mutate SDK state',()=>{
  for(const kind of ['text','thinking','toolcall']) for(const phase of ['start','delta','end']) {
    const type=kind+'_'+phase;
    const fields=phase==='delta'?{delta:'fragment'}:phase==='end'?(kind==='toolcall'?{toolCall:{type:'toolCall',id:'call',name:'write',arguments:{content:'exact arguments'}}}:{content:'exact end'}):{};
    const raw=update(type,fields);const before=JSON.stringify(raw);const projected=projectSdkEvent(raw);
    assert.deepEqual(projected,{type:'message_update',projection:SDK_PROGRESS_CONTRACT,assistantMessageEvent:{type,contentIndex:0,...fields}});
    assert.equal(JSON.stringify(raw),before);
  }
});

test('unknown envelopes, keys or types use the identical raw fallback',()=>{
  const examples=[{...update('text_delta',{delta:'x'}),future:true},update('future_delta',{delta:'x'}),update('text_delta',{delta:1}),update('text_delta',{delta:'x',future:'[REDACTED]'}),update('text_delta',{delta:'x'}, {...partial(),future:'[REDACTED]'})];
  examples.push({...update('text_delta',{delta:'x'}),message:{...partial(),role:'user'}});
  examples.push(update('text_delta',{delta:'x',contentIndex:true}));
  examples.push(update('text_delta',{delta:'x'},{...partial(),responseId:42}));
  for(const raw of examples)assert.equal(projectSdkEvent(raw),raw);
  for(const type of ['message_start','message_end','agent_end','tool_execution_start','tool_execution_update','tool_execution_end']) {
    const event={type,message:partial(),args:{command:'exact'},result:{content:'exact'}};assert.equal(projectSdkEvent(event),event);
  }
});

test('discarded cumulative contents are never serialized or scanned, including redacted/no-delta starts',()=>{
  const snapshot=partial();Object.defineProperty(snapshot.content[0],'text',{enumerable:true,get(){throw new Error('cumulative content was read');}});
  assert.doesNotThrow(()=>JSON.stringify(projectSdkEvent(update('text_delta',{delta:'new'},snapshot))));
  const redacted={...partial(),content:[{type:'thinking',thinking:'',thinkingSignature:'opaque',redacted:true}]};
  assert.equal(projectSdkEvent(update('thinking_start',{},redacted)).assistantMessageEvent.type,'thinking_start');
  const final={type:'message_end',message:redacted};assert.equal(projectSdkEvent(final),final);
  const aborted={type:'message_end',message:{...partial(),stopReason:'aborted',errorMessage:'interrupted'}};assert.equal(projectSdkEvent(aborted),aborted);
  assert.equal([projectSdkEvent(update('text_delta',{delta:'unfinished'}))].filter(x=>x.type==='message_end').length,0);
});

test('serialized growing-prefix output is linear in deltas plus retained final content',()=>{
  const sizes=[];
  for(const n of [64,128,256]) {
    let total=0;for(let i=1;i<=n;i++)total+=Buffer.byteLength(JSON.stringify(projectSdkEvent(update('text_delta',{delta:'x'.repeat(32)},partial('x'.repeat(i*32))))));
    total+=Buffer.byteLength(JSON.stringify(projectSdkEvent({type:'message_end',message:partial('x'.repeat(n*32))})));
    sizes.push(total);assert.ok(total<n*300+1000);
  }
  assert.ok(sizes[1]<sizes[0]*2.1);assert.ok(sizes[2]<sizes[1]*2.1);
});

test('actual pinned SDK producer preserves transcript metrics recovery and strict redaction consumers',async()=>{
  const {agentLoop}=await import('@earendil-works/pi-agent-core');
  const {createAssistantMessageEventStream}=await import('@earendil-works/pi-ai');
  const {Type}=await import('typebox');const {spawnSync}=await import('node:child_process');
  let calls=0;
  const streamFn=()=>{
    const stream=createAssistantMessageEventStream();const first=calls++===0;
    queueMicrotask(()=>{
      const message=partial();message.stopReason=first?'toolUse':'stop';message.content=[];
      stream.push({type:'start',partial:message});
      if(first)for(const kind of ['text','thinking','toolcall']){
        const call={type:'toolCall',id:'fixture-call',name:'bash',arguments:{command:'public fixture command'}};
        const content=kind==='text'?{type:'text',text:'public text'}:kind==='thinking'?{type:'thinking',thinking:'public thinking'}:call;
        const contentIndex=message.content.length;message.content.push(content);
        stream.push({type:kind+'_start',contentIndex,partial:message});
        stream.push({type:kind+'_delta',contentIndex,delta:kind==='toolcall'?'{}':'fragment',partial:message});
        stream.push({type:kind+'_end',contentIndex,...(kind==='toolcall'?{toolCall:call}:{content:'exact '+kind}),partial:message});
      }
      else message.content.push({type:'text',text:'Exact public final.'});
      stream.push({type:'done',reason:message.stopReason,message});
    });return stream;
  };
  const tool={name:'bash',label:'Fixture',description:'Public fixture',parameters:Type.Object({command:Type.String()}),execute:async()=>({content:[{type:'text',text:'Exact public result'}],structuredContent:{exit_code:0}})};
  const context={messages:[],tools:[tool]};const model={id:'fixture-model',name:'fixture',api:'openai-completions',provider:'fixture',reasoning:false,input:['text'],cost:{input:0,output:0,cacheRead:0,cacheWrite:0},contextWindow:8192,maxTokens:2048};
  const events=[];for await(const event of agentLoop([{role:'user',content:'Public task',timestamp:0}],context,{model,convertToLlm:messages=>messages},undefined,streamFn))events.push(JSON.parse(JSON.stringify(event)));
  assert.equal(calls,2);const updates=events.filter(e=>e.type==='message_update');assert.equal(new Set(updates.map(e=>e.assistantMessageEvent.type)).size,9);
  const frames=events.map((native,index)=>({type:'event',event:'sdk',seq:index,clockDomain:'pi-worker-hrtime:00000000-0000-4000-8000-000000000001',monotonicNs:String(1000+index),identity:{runId:'run',trialId:'trial',attemptId:1,recoveryEpoch:0,controlEpoch:0},native}));
  const projected=frames.map(frame=>({...frame,native:projectSdkEvent(frame.native)}));
  for(let i=0;i<frames.length;i++)if(frames[i].native.type!=='message_update')assert.deepEqual(projected[i],frames[i]);else assert.equal(projected[i].native.projection,SDK_PROGRESS_CONTRACT);
  const script=String.raw`
import sys,json,tempfile,copy
from pathlib import Path
sys.path.insert(0,str(Path.cwd().parent))
from auditing.evidence import pi_transcript
from auditing.source_redaction import coverage
from tool_metrics import collect_tool_metrics
from registered_recovery import RegisteredRecovery
raw,projected=json.load(sys.stdin)
a,ap=pi_transcript(raw);b,bp=pi_transcript(projected)
assert a==b and ap['source_events_sha256']!=bp['source_events_sha256']
assert coverage(raw)['complete_semantic_projection_sha256']==coverage(projected)['complete_semantic_projection_sha256']
with tempfile.TemporaryDirectory() as directory:
 p=Path(directory)/'events.jsonl'
 def metrics(records):
  p.write_text(''.join(json.dumps(row)+'\n' for row in records));return collect_tool_metrics(p)
 x,y=metrics(raw),metrics(projected)
 assert x['tools']==y['tools'] and x['groups']==y['groups']
r=object.__new__(RegisteredRecovery);r.events=type('Events',(),{'debug_logging':True})();r.spec={'system':'nocp'};r.records=lambda:raw
first=r.completed_tool();r.records=lambda:projected
assert first is not None and first==r.completed_tool()
# Retained semantic and unknown source markers still refuse.
bad=copy.deepcopy(projected)
next(row for row in bad if row['native']['type']=='message_end' and row['native']['message']['role']=='assistant')['native']['message']['content'][0]['text']='[REDACTED]'
unknown=projected+[{'type':'event','event':'sdk','native':{'type':'unknown','opaque':'[REDACTED]'}}]
for records in (bad,unknown):
 try:coverage(records)
 except ValueError:pass
 else:raise AssertionError('strict redaction refusal was lost')
print('actual SDK producer consumer equality and redaction refusal passed')
`;
  const result=spawnSync(process.env.AGENTSFS_TEST_PYTHON??'python3',['-c',script],{input:JSON.stringify([frames,projected]),encoding:'utf8',cwd:new URL('..',import.meta.url)});
  assert.equal(result.status,0,result.stdout+result.stderr);
});

test('default worker logging omits content before any cumulative getter or serialization',async()=>{
  const {projectWorkerEvent}=await import('../dist/sdk-progress.js');
  const content={};Object.defineProperty(content,'text',{enumerable:true,get(){throw Error('content scanned');}});
  assert.equal(projectWorkerEvent('provider.stream',{native:content}),null);
  assert.equal(projectWorkerEvent('sdk',{native:{type:'message_update',message:content}}),null);
  const end=projectWorkerEvent('extension.event',{native:{type:'turn_end',context:content,turnIndex:3}});
  assert.equal(JSON.stringify(end).includes('context'),false);
  const message=projectWorkerEvent('sdk',{native:{type:'message_end',message:{role:'assistant',timestamp:42,content,usage:{input:1,output:2},stopReason:'stop'}}});
  assert.deepEqual(message.native.message_metadata,{role:'assistant',timestamp:42,usage:{input:1,output:2},stopReason:'stop'});
  const raw={native:{type:'message_end',message:{content:'SENTINEL'}}};
  assert.equal(projectWorkerEvent('sdk',raw,true),raw);
});
