import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {ResidentBridge,toolMetadata,nativeOutcome} from '../bridge.mjs';
const config=arm=>({arm,socket:'/tmp/native.sock',workspaceRoot:'/host/mnt',containerWorkspace:'/app',scopeControlRoot:'/scope',runId:'run',sandboxContainer:'actual-container',nativeExecutionKey:'pi-exec-'+randomUUID()});
const defer=()=>{let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};};
function ownerRPC(){const calls=[];return {calls,rpc:async(_socket,request)=>{calls.push(request);return {ok:true,run_id:'run',owner_id:'owner-1',sequence:0,completed_sequence:0,directive:request.tool_name==='exec'?{scope_control_key:'tool-1',scope_control_token:'a'.repeat(32)}:{}};}};}

test('native metadata excludes file contents/edit payloads and builtin bash outcome uses structured exit',()=>{
 assert.deepEqual(toolMetadata({path:'a',content:'secret',edits:[{oldText:'private'}],command:'make',cwd:'/app'}),{path:'a',command:'make',cwd:'/app'});
 assert.deepEqual(nativeOutcome('bash',{structuredContent:{exit_code:0}}),{success:true,exit_code:0});
 assert.deepEqual(nativeOutcome('bash',{structuredContent:{exit_code:2},isError:true}),{success:false,exit_code:2});
 assert.equal(nativeOutcome('bash',{content:[{type:'text',text:'exit 0'}]}).success,false);
});

test('actual tool-end acceptance precedes return; later read waits same serialized transaction without adding checkpoint op',async()=>{
 const native=ownerRPC();const end=defer();let invokedRead=false;
 const bridge=new ResidentBridge(config('opt'),{rpc:async(socket,request)=>{if(request.op==='tool_end'&&request.tool_name==='write')await end.promise;return native.rpc(socket,request);}});
 await bridge.register('pi-session');
 const first=bridge.runTool({toolName:'write',toolCallId:'write-1',args:{path:'x',content:'private'}},async()=>({content:[]}));
 const read=bridge.runTool({toolName:'read',toolCallId:'read-1',args:{path:'x'}},async()=>{invokedRead=true;return {content:[]};});
 await new Promise(r=>setImmediate(r));assert.equal(invokedRead,false);
 end.resolve();await first;await read;assert.equal(invokedRead,true);
 assert.deepEqual(native.calls.map(x=>x.op),['register_incarnation','tool_start','tool_end','tool_start','tool_end']);
 assert.equal(native.calls[3].tool_name,'read');assert.deepEqual(native.calls[1].params,{path:'x'});
});

test('Base waits existing save flush; Opt admits inference without artificial save/flush',async()=>{
 const saved=defer();const baseNative=ownerRPC();let admitted=false;
 const base=new ResidentBridge(config('base'),{rpc:async(socket,request)=>{if(request.op==='flush')await saved.promise;return baseNative.rpc(socket,request);}});
 await base.register('session');const wait=base.beforeRequest().then(()=>admitted=true);
 await new Promise(r=>setImmediate(r));assert.equal(admitted,false);saved.resolve();await wait;
 const optNative=ownerRPC();const opt=new ResidentBridge(config('opt'),{rpc:optNative.rpc});await opt.register('session');await opt.beforeRequest();
 assert.deepEqual(optNative.calls.map(x=>x.op),['register_incarnation']);
 assert.deepEqual(baseNative.calls.map(x=>x.op),['register_incarnation','flush']);
});

test('failed partial mutation still gets a native unsuccessful end receipt and next tool may run',async()=>{
 const native=ownerRPC();const bridge=new ResidentBridge(config('base'),{rpc:native.rpc});await bridge.register('session');
 await assert.rejects(bridge.runTool({toolName:'write',toolCallId:'partial',args:{path:'x'}},async()=>{throw new Error('partial write failed');}),/partial write/);
 const ended=native.calls.find(x=>x.op==='tool_end');assert.equal(ended.success,false);assert.equal(ended.tool_name,'write');
 await bridge.runTool({toolName:'read',toolCallId:'inspect',args:{path:'x'}},async()=>({content:[]}));
});

test('native end/owner failure fences subsequent model/tool admission and cannot masquerade as committed point',async()=>{
 const native=ownerRPC();const bridge=new ResidentBridge(config('opt'),{rpc:async(socket,request)=>{const result=await native.rpc(socket,request);return request.op==='tool_end'?{...result,owner_id:'replacement-owner'}:result;}});await bridge.register('session');
 await assert.rejects(bridge.runTool({toolName:'edit',toolCallId:'edit-1',args:{path:'x'}},async()=>({content:[]})),/owner changed/);
 await assert.rejects(bridge.beforeRequest(),/owner changed/);
 let executed=false;await assert.rejects(bridge.runTool({toolName:'read',toolCallId:'read-2',args:{path:'x'}},async()=>{executed=true;}),/owner changed/);assert.equal(executed,false);
});

test('native exec scope directive is mandatory for observing/dynamic arms and stays out of task command metadata',async()=>{
 const native=ownerRPC();const bridge=new ResidentBridge(config('observe'),{rpc:native.rpc});await bridge.register('session');
 await bridge.runTool({toolName:'bash',toolCallId:'bash-1',args:{command:'make'}},async()=>{assert.deepEqual(bridge.scopeEnvironment(),{AGENTFS_SCOPE_CONTROL_DIR:'/scope/tool-1',AGENTFS_SCOPE_CONTROL_TOKEN:'a'.repeat(32)});return {structuredContent:{exit_code:0}};});
 assert.equal(native.calls.at(-1).success,true);assert.equal(native.calls.at(-1).exit_code,0);
 assert.ok(!JSON.stringify(native.calls[1].params).includes('scope_control_token'));
});

test('same logical Pi session receives distinct native incarnation on restart without changing Goal/session',async()=>{
 const native=ownerRPC();const first=new ResidentBridge(config('base'),{rpc:native.rpc});const second=new ResidentBridge(config('base'),{rpc:native.rpc});
 await first.register('same-pi-session');await second.register('same-pi-session');
 assert.notEqual(native.calls[0].session_id,native.calls[1].session_id);
 assert.equal(first.registration.sessionId,second.registration.sessionId);
 assert.ok(native.calls.every(call=>call.spawner_session_id===null));
});
test('persistent residual-writer scope failure fences model and later tools after failed native end',async()=>{
 const native=ownerRPC();const bridge=new ResidentBridge(config('persistent'),{rpc:async(socket,request)=>({...await native.rpc(socket,request),...(request.op==='tool_end'?{execution_scope:{complete:false,drained:true}}:{})})});
 await bridge.register('session');
 await assert.rejects(bridge.runTool({toolName:'bash',toolCallId:'background',args:{command:'work'}},async()=>({structuredContent:{exit_code:0}})),/scope rejected/);
 assert.equal(native.calls.at(-1).op,'tool_end');
 await assert.rejects(bridge.beforeRequest(),/scope rejected/);
});

test('native execution key is allocated by host before immutable Docker labels',async()=>{
 const native=ownerRPC();const cfg=config('base');cfg.nativeExecutionKey='host-preallocated-native-key';
 const bridge=new ResidentBridge(cfg,{rpc:native.rpc});await bridge.register('logical-pi-session');
 assert.equal(native.calls[0].session_id,cfg.nativeExecutionKey);assert.equal(bridge.registration.sessionId,'logical-pi-session');
 const missing={...cfg};delete missing.nativeExecutionKey;assert.throws(()=>new ResidentBridge(missing),/nativeExecutionKey/);
});

test('observed execution and RPC times retain source clock and call identity on failure',async()=>{
 const native=ownerRPC();const events=[];const bridge=new ResidentBridge(config('opt'),{rpc:native.rpc,emit:(event,data)=>events.push({event,...data})});await bridge.register('session');
 await assert.rejects(bridge.runTool({toolName:'write',toolCallId:'partial',args:{path:'x'}},async()=>{throw new Error('partial');}),/partial/);
 const execution=events.find(e=>e.event==='agentsfs.tool.executed');
 const rpc=events.find(e=>e.event==='agentsfs.rpc.receipt'&&e.op==='tool_end');
 assert.equal(execution.callId,rpc.callId);assert.ok(rpc.callId.endsWith('-partial'));
 assert.ok(BigInt(execution.completedMonotonicNs)>=BigInt(execution.startedMonotonicNs));
 assert.match(execution.clockDomain,/^agentsfs-bridge-hrtime:/);
 assert.equal(rpc.clockDomain,execution.clockDomain);
 assert.equal(native.calls.filter(c=>c.op==='tool_end').length,1);
});

test('in-place restore retires an incarnation without a run fence; no request leaves it and a new one registers with the restarted owner',async()=>{
 const native=ownerRPC();const emitted=[];const bridge=new ResidentBridge(config('base'),{rpc:native.rpc,emit:name=>emitted.push(name)});
 await bridge.register('session');
 const lease=bridge.runTool({toolName:'bash',toolCallId:'busy',args:{command:'make'}},async()=>{assert.throws(()=>bridge.retire('restore'),/active workspace lease/);return {structuredContent:{exit_code:0}};});
 await lease;
 bridge.retire('retired for an in-place native restore');
 assert.ok(emitted.includes('agentsfs.bridge.retired'));assert.ok(!emitted.includes('agentsfs.bridge.fenced'));
 const before=native.calls.length;
 await assert.rejects(bridge.beforeRequest(),/retired/);
 await assert.rejects(bridge.runTool({toolName:'write',toolCallId:'late',args:{path:'x'}},async()=>({content:[]})),/retired/);
 assert.equal(native.calls.length,before);
 const restarted={calls:[],rpc:async(_socket,request)=>{restarted.calls.push(request);return {ok:true,run_id:'run',owner_id:'owner-2',sequence:0,completed_sequence:0};}};
 const next=new ResidentBridge(bridge.config,{rpc:restarted.rpc});await next.register('session');
 assert.notEqual(next.incarnation,bridge.incarnation);assert.equal(next.owner,'owner-2');
 assert.deepEqual(restarted.calls.map(x=>[x.op,x.session_id]),[['register_incarnation',bridge.config.nativeExecutionKey]]);
});
