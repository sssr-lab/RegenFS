/** Real pinned SDK + HTTP + Unix RPC, with explicitly fake native kernel/controller receipts. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer as createHTTP} from 'node:http';
import {createServer as createUnix} from 'node:net';
import {mkdtemp,writeFile,readFile,rm} from 'node:fs/promises';
import {mkdirSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
const here=dirname(fileURLToPath(import.meta.url));
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';

async function start({arm='base',failFlush=false,failRegister=false,limits={},steps=[{name:'write',arguments:{path:'marker',content:'PI-WRITE'}},{name:'update_goal',arguments:{status:'complete'}},null]}={}) {
 const dir=await mkdtemp(join(tmpdir(),'agentsfs-pi-sdk-'));const operations=[],http=[];
 // A shell's scope bootstrap waits for this reply; the fake attaches nothing.
 const scope=r=>{if(r.op!=='tool_start'||r.tool_name!=='exec')return {};const token='a'.repeat(32);mkdirSync(join(dir,'scope'));writeFileSync(join(dir,'scope/ready'),token+'\n');return {scope_control_key:'scope',scope_control_token:token};};
 const socket=join(dir,'c.sock');const controller=createUnix(client=>{let data='';client.on('data',part=>{data+=part;const end=data.indexOf('\n');if(end<0)return;const r=JSON.parse(data.slice(0,end));operations.push(r);client.end(JSON.stringify(failRegister&&r.op==='register_incarnation'?{ok:false,error:'sandbox register failed'}:failFlush&&r.op==='flush'?{ok:false,error:'native saver failed'}:{ok:true,run_id:'run',owner_id:'original-owner',sequence:0,completed_sequence:0,directive:scope(r)})+'\n');});});
 await new Promise(r=>controller.listen(socket,r));
 const model=createHTTP(async(req,res)=>{let text='';for await(const chunk of req)text+=chunk;http.push(JSON.parse(text));
  const tool=steps[http.length-1];
  res.writeHead(200,{'content-type':'text/event-stream'});const common={id:'model-'+http.length,object:'chat.completion.chunk',created:1,model:'fixture'};
  const delta=tool?{tool_calls:[{index:0,id:'tool-'+http.length,type:'function',function:{name:tool.name,arguments:JSON.stringify(tool.arguments)}}]}:{content:'done'};
  for(const chunk of [{choices:[{index:0,delta:{role:'assistant',...delta},finish_reason:null}]},{choices:[{index:0,delta:{},finish_reason:tool?'tool_calls':'stop'}],usage:{prompt_tokens:10,completion_tokens:5,total_tokens:15}}])res.write('data: '+JSON.stringify({...common,...chunk})+'\n\n');res.end('data: [DONE]\n\n');});
 await new Promise(r=>model.listen(0,'127.0.0.1',r));
 const config={cwd:dir,sessionDir:join(dir,'session'),methodToolFactory:resolve(here,'../pi-extension.ts'),model:{provider:'fixture',id:'fixture',fixture:true,api:'openai-completions',baseUrl:'http://127.0.0.1:'+model.address().port+'/v1'},limits:{maxModelRequests:steps.length+1,maxContinuations:0,...limits}};
 const path=join(dir,'config.json');await writeFile(path,JSON.stringify(config));
 const bridge={arm,socket,runId:'run',sandboxContainer:'fixture-not-native-container',nativeExecutionKey:'fixture-host-native-key',workspaceRoot:dir,containerWorkspace:dir,scopeControlRoot:dir};
 const child=spawn(process.execPath,[resolve(here,'../../pi/dist/worker.js'),'--config',path],{env:{...process.env,AGENTFS_PI_BRIDGE_JSON:JSON.stringify(bridge)},stdio:['pipe','pipe','pipe']});
 let initialized=false;let stderr='';child.stderr.on('data',chunk=>stderr+=chunk);let id=0;const pending=new Map(),frames=[];
 const ready=new Promise((yes,no)=>pending.set('ready',{yes,no}));
 createInterface({input:child.stdout}).on('line',line=>{const f=JSON.parse(line);frames.push(f);const target=pending.get(f.type==='ready'?'ready':f.id);if(target&&(f.type==='ready'||f.type==='response')){pending.delete(f.type==='ready'?'ready':f.id);f.ok===false?target.no(new Error(JSON.stringify(f.error))):target.yes(f.result??f);}});
 child.on('exit',code=>{for(const value of pending.values())value.no(new Error('worker exit '+code+': '+stderr));});
 const call=(op,args={})=>new Promise((yes,no)=>{const key=++id;pending.set(key,{yes,no});child.stdin.write(JSON.stringify({id:key,op,args})+'\n');});
 const close=async()=>{if(child.exitCode===null){if(initialized){try{await call('shutdown');}catch{}}child.kill('SIGKILL');}model.closeAllConnections();await new Promise(r=>model.close(r));await new Promise(r=>controller.close(r));await rm(dir,{recursive:true,force:true});};
 try{await ready;initialized=true;}catch(error){await close();throw error;}
 return {dir,http,operations,frames,call,close};
}

test('actual SDK builtin write is bracketed by resident RPC and Goal remains native', {timeout:30000},async()=>{
 const f=await start();try{await f.call('goal.create',{objective:'Create marker using real Pi write'});const result=await f.call('prompt',{text:'Do the goal.'});assert.equal(result.nativeGoal.goal.status,'complete');assert.equal(await readFile(join(f.dir,'marker'),'utf8'),'PI-WRITE');assert.deepEqual(f.operations.map(r=>r.op),['register_incarnation','flush','tool_start','tool_end','flush','flush']);assert.equal(f.operations.find(r=>r.op==='tool_start').tool_name,'write');}finally{await f.close();}
});
test('provider hook abort makes Base flush failure fail closed before real HTTP admission', {timeout:30000},async()=>{
 const f=await start({failFlush:true});try{await f.call('goal.create',{objective:'Fail closed if native saver fails'});const result=await f.call('prompt',{text:'Do the goal.'});assert.equal(f.http.length,0);assert.ok(result.nativeGoal.goal.status==='paused'||result.error);assert.ok(f.frames.some(r=>r.event==='extension.error'));}finally{await f.close();}
});

test('required method factory session_start rejection fails startup without ready', {timeout:10000},async()=>{
 await assert.rejects(start({failRegister:true}),/Required method factory session_start failed/);
});

test('a bash limit gives the model the same error here as on the default path, and the next command runs', {timeout:30000},async()=>{
 const f=await start({limits:{bashTimeoutSeconds:1},steps:[{name:'bash',arguments:{command:'echo before; sleep 30'}},{name:'update_goal',arguments:{status:'complete'}},null]});
 try{await f.call('goal.create',{objective:'Run past the limit'});const result=await f.call('prompt',{text:'Do it.'});
  assert.equal(result.nativeGoal.goal.status,'complete');
  assert.equal(f.http[1].messages.find(m=>m.role==='tool').content,'before\n\n\nCommand timed out after 1 seconds');
  const record=f.frames.find(e=>e.event==='bash.timeout.result');assert.equal(record.timedOut,true);assert.equal(record.modelTimeoutSeconds,null);assert.equal(record.effectiveTimeoutSeconds,1);
  assert.deepEqual(JSON.parse(f.http[1].messages.flatMap(m=>m.tool_calls??[])[0].function.arguments),{command:'echo before; sleep 30'});
  assert.ok(f.operations.some(r=>r.op==='tool_end'&&r.tool_name==='exec'&&r.success===false&&r.exit_code===null));
 }finally{await f.close();}
});
