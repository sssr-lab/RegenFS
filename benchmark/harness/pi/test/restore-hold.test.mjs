import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, rm, chmod } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

async function fixture(script, limits = {}, sessionFile, prepare) {
  const dir = await mkdtemp(join(tmpdir(), 'pi-worker-test-'));
  const requests = [];
  const server = createServer(async (req, res) => {
    let body = ''; for await (const chunk of req) body += chunk;
    requests.push({ path: req.url, body: JSON.parse(body), headers: req.headers });
    const step = script.shift() ?? { text: 'Done.' };
    if (step.hang) return;
    await step.beforeReply?.();
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
    const base = { id: `req-${requests.length}`, object: 'chat.completion.chunk', created: 1, model: 'fixture-model' };
    const send = obj => res.write(`data: ${JSON.stringify({ ...base, ...obj })}\n\n`);
    send({ choices: [{ index: 0, delta: { role: 'assistant' }, finish_reason: null }] });
    if (step.thinking) send({ choices: [{ index: 0, delta: { reasoning_content: step.thinking }, finish_reason: null }] });
    if (step.tool) send({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: `tool-${requests.length}`, type: 'function', function: { name: step.tool, arguments: JSON.stringify(step.args) } }] }, finish_reason: null }] });
    else send({ choices: [{ index: 0, delta: { content: step.text ?? 'still working' }, finish_reason: null }] });
    send({ choices: [{ index: 0, delta: {}, finish_reason: step.tool ? 'tool_calls' : 'stop' }], usage: { prompt_tokens: 11, completion_tokens: 7, total_tokens: 18 } });
    res.end('data: [DONE]\n\n');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const cfg = { compaction: {keepRecentTokens: 100}, cwd: dir, sessionDir: join(dir, 'sessions'), sessionFile, model: { provider: 'fixture', fixture: true, id: 'fixture-model', api: 'openai-completions', baseUrl: `http://127.0.0.1:${server.address().port}/v1` }, limits: { maxModelRequests: 20, maxContinuations: 2, ...limits } };
  const extra = prepare ? await prepare(dir) : {};
  Object.assign(cfg, { ...extra.config, model: { ...cfg.model, ...extra.config?.model } });
  const configPath = join(dir, 'config.json'); await writeFile(configPath, JSON.stringify(cfg));
  const child = spawn(process.execPath, [resolve('dist/worker.js'), '--config', configPath], { stdio: ['pipe', 'pipe', 'pipe'], env: {...process.env, ...extra.env} });
  let stderr = ''; child.stderr.on('data', x => stderr += x);
  const events = [], pending = new Map(); let next = 0;
  const ready = new Promise((yes, no) => { pending.set('ready', { yes, no }); });
  const lines = createInterface({ input: child.stdout });
  lines.on('line', line => {
    const frame = JSON.parse(line); events.push(frame);
    if (frame.type === 'ready') { pending.get('ready')?.yes(frame); pending.delete('ready'); }
    if (frame.type === 'response') { const p = pending.get(frame.id); if (p) { pending.delete(frame.id); frame.ok ? p.yes(frame.result) : p.no(new Error(JSON.stringify(frame.error))); } }
  });
  child.on('exit', code => { for (const p of pending.values()) p.no(new Error(`Worker exited ${code}: ${stderr}`)); });
  const call = (op, args = {}) => new Promise((yes, no) => { const id = ++next; pending.set(id, { yes, no }); child.stdin.write(JSON.stringify({ id, op, args }) + '\n'); });
  const close = async () => { if (child.exitCode === null) { try { await call('shutdown'); } catch {} child.kill('SIGTERM'); } server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); await rm(dir, { recursive: true, force: true }); };
  try {
    await Promise.race([ready, new Promise((_, no) => setTimeout(() => no(new Error(`Not ready: ${stderr}`)), 10000).unref())]);
  } catch (error) { await close(); throw error; }
  return { dir, requests, events, call, close, child, stderr: () => stderr };
}


const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

test('restore startup and navigation retain active Goal leaf with no automatic work until one fresh release', {timeout:30000}, async () => {
  const retained = await mkdtemp(join(tmpdir(),'pi-restore-history-'));
  let source;
  const original = await fixture([{text:'Seed the public session.'}], {maxContinuations:0});
  try {
    await original.call('prompt',{text:'Create a public session before the historical Goal.'});
    const created = await original.call('goal.create',{objective:'Keep the original historical Goal'});
    source = await original.call('session.info');source.goal = created.goal;
    await writeFile(join(retained,'history.jsonl'),await readFile(source.path));
  } finally {await original.close();}
  const f = await fixture([
    {tool:'write',args:{path:'fresh.txt',content:'after target'}},
    {tool:'update_goal',args:{status:'complete'}}, {text:'Original task continued.'}
  ],{maxContinuations:0},join(retained,'history.jsonl'),async()=>({config:{restoreHold:true,identity:{recoveryEpoch:0,controlEpoch:0}}}));
  try {
    await wait(200);
    const target = await f.call('session.info');
    assert.equal(target.leafId,source.leafId,'loading a held active Goal must not append automatic continuation/error entries');
    assert.equal(target.nativeGoal.goal.goalId,source.goal.goalId);
    assert.equal(target.nativeGoal.goal.status,'active');
    assert.equal(target.restoreHold.active,true);
    const small=await f.call('session.info',{includeEntries:false});
    assert.equal(Object.hasOwn(small,'entries'),false);
    assert.equal(small.leafId,target.leafId);
    assert.deepEqual(small.nativeGoal,target.nativeGoal);
    assert.equal(f.requests.length,0);
    assert.equal(f.events.filter(e=>e.event==='sdk'&&e.native?.type==='agent_end').length,0);
    await f.call('session.navigate',{targetId:source.leafId,restoreHold:true});
    await wait(150);
    assert.equal((await f.call('session.info')).leafId,source.leafId);
    await assert.rejects(f.call('prompt',{text:'Too early.',resumeRestored:true}),/new.*controlEpoch|newer.*epoch/);
    await assert.rejects(f.call('prompt',{text:'No implicit release.'}),/held/);
    const rebound=await f.call('control.rebind',{identity:{recoveryEpoch:1,controlEpoch:1},ledger:target.ledger,restoreHold:true});
    assert.equal(rebound.restoreHold.active,true);
    await f.call('prompt',{text:'Continue the original tracked task.',resumeRestored:true});
    await wait(150);
    const final=await f.call('session.info');
    assert.equal(final.nativeGoal.goal.goalId,source.goal.goalId);
    assert.equal(final.nativeGoal.goal.status,'complete');
    assert.equal(final.ledger.requests,3);assert.equal(final.ledger.tools,2);
    assert.equal(await readFile(join(f.dir,'fresh.txt'),'utf8'),'after target');
    assert.ok(f.requests.every(r=>r.headers['x-agentsfs-control-epoch']==='1'));
    assert.equal(final.restoreHold.active,false);
  } finally {await f.close();await rm(retained,{recursive:true,force:true});}
});

async function historicalGoal(status) {
  const directory=await mkdtemp(join(tmpdir(),'pi-goal-history-'));
  const f=await fixture([{text:'Public seed.'}],{maxContinuations:0});
  try {
    await f.call('prompt',{text:'Record the public seed.'});
    await f.call('goal.create',{objective:'Continue this original Goal only'});
    if (status==='paused') await f.call('prompt',{text:'/goal pause'});
    else if (status!=='active') await f.call('goal.update',{status});
    const info=await f.call('session.info');
    const path=join(directory,'saved.jsonl');await writeFile(path,await readFile(info.path));
    return {directory,path,info};
  } finally {await f.close();}
}

test('session.open holds paused and complete native Goal states without reactivation or duplicate resume', {timeout:30000},async()=>{
  for (const status of ['paused','complete']) {
    const saved=await historicalGoal(status);
    const f=await fixture([{tool:'update_goal',args:{status:'complete'}},{text:'Resumed once.'}],{maxContinuations:0},undefined,
      async()=>({config:{identity:{recoveryEpoch:0,controlEpoch:0}}}));
    try {
      await f.call('session.open',{path:saved.path,restoreHold:true});await wait(180);
      const current=await f.call('session.info');
      assert.equal(current.nativeGoal.goal.status,status);
      assert.equal(current.leafId,saved.info.leafId);
      assert.equal(current.restoreHold.active,true);
      assert.equal(f.requests.length,0);
      await f.call('control.rebind',{identity:{recoveryEpoch:1,controlEpoch:1},ledger:current.ledger,restoreHold:true});
      if (status==='complete') {
        await assert.rejects(f.call('prompt',{text:'Never reopen the completed task.',resumeRestored:true}),/Completed restored Goal/);
        assert.equal(f.requests.length,0);
        assert.equal((await f.call('goal.get')).goal.status,'complete');
      } else {
        const result=await f.call('prompt',{text:'/goal resume',resumeRestored:true});
        assert.equal(result.nativeGoal.goal.goalId,current.nativeGoal.goal.goalId);
        assert.equal(result.nativeGoal.goal.status,'complete');
        assert.equal(f.requests.length,2);
        assert.equal(result.ledger.continuations,0,'one explicit /goal resume must not also replay an old automatic custom delivery');
      }
    } finally {await f.close();await rm(saved.directory,{recursive:true,force:true});}
  }
});

test('restored explicit prompt remains cancellable and cannot bypass held state with compact', {timeout:30000},async()=>{
  const saved=await historicalGoal('active');
  const f=await fixture([{hang:true}],{maxContinuations:0,settleTimeoutMs:1000},saved.path,
    async()=>({config:{restoreHold:true,identity:{recoveryEpoch:0,controlEpoch:0}}}));
  try {
    await assert.rejects(f.call('session.compact'),/held/);
    assert.equal(f.requests.length,0);
    const info=await f.call('session.info');
    await f.call('control.rebind',{identity:{recoveryEpoch:1,controlEpoch:1},ledger:info.ledger,restoreHold:true});
    const prompt=f.call('prompt',{text:'Continue original task.',resumeRestored:true});
    const until=Date.now()+5000;while (!f.requests.length&&Date.now()<until) await wait(5);
    assert.equal(f.requests.length,1);
    const cancelled=await f.call('abort');assert.equal(cancelled.stopped,'cancelled');
    const result=await prompt;assert.equal(result.settled,true);assert.equal(result.stopped,'cancelled');
    assert.equal(result.ledger.requests,1);
    await wait(150);assert.equal(f.requests.length,1);
  } finally {await f.close();await rm(saved.directory,{recursive:true,force:true});}
});

test('Goal event timer retains old authority after native epoch advance and cannot borrow a rebound prompt',async()=>{
  const {AsyncLocalStorage}=await import('node:async_hooks');
  const {GoalRestoreHold}=await import('../dist/goal-restore-hold.js');
  const directory=await mkdtemp(join(tmpdir(),'pi-goal-delivery-'));
  const path=join(directory,'epoch.json');await writeFile(path,'{"epoch":0}');
  let identity={recoveryEpoch:0,controlEpoch:0};const scopes=new AsyncLocalStorage();
  const hold=new GoalRestoreHold(()=>identity,scopes,()=>path);
  const handlers=new Map(),delivered=[];
  const pi={on:(name,handler)=>{handlers.set(name,handler);},sendMessage:(...args)=>delivered.push(args),sendUserMessage:(...args)=>delivered.push(args)};
  const facade=hold.facade(pi);
  facade.on('session_tree',()=>{setTimeout(()=>facade.sendMessage({content:'old'},{triggerTurn:true}),25);});
  handlers.get('session_tree')();
  await writeFile(path,'{"epoch":1}');await wait(45);
  assert.equal(delivered.length,0);assert.equal(hold.state().active,true);assert.equal(hold.state().epoch,0);
  facade.on('agent_end',()=>{setTimeout(()=>facade.sendUserMessage('stale queued continuation'),35);});
  handlers.get('agent_end')();
  identity={recoveryEpoch:1,controlEpoch:1};hold.enter();
  assert.equal(hold.state().epoch,0,'rebind enter is idempotent');hold.release();
  scopes.run(Object.freeze({...identity}),()=>facade.sendUserMessage('the one explicit current delivery'));
  await wait(65);
  assert.equal(delivered.length,1);assert.equal(delivered[0][0],'the one explicit current delivery');
  assert.equal(hold.state().active,false,'late old timer must not re-hold the new prompt');
  const other=hold.facade(pi);scopes.run(Object.freeze({...identity}),()=>facade.sendUserMessage('old session factory'));
  assert.equal(delivered.length,1);
  scopes.run(Object.freeze({...identity}),()=>other.sendMessage({content:'ordinary current continuation'},{triggerTurn:true}));
  assert.equal(delivered.length,2,'ordinary current Goal delivery remains enabled');
  await rm(directory,{recursive:true,force:true});
});

test('advanced external native epoch holds old automatic Goal delivery before rebind without provider rejection', {timeout:30000},async()=>{
  let path;
  const f=await fixture([{tool:'update_goal',args:{status:'complete'}},{text:'Current host continuation.'}],{maxContinuations:0},undefined,async dir=>{
    path=join(dir,'authority.json');await writeFile(path,'{"epoch":0}');
    return {config:{recoveryAuthorityFile:path,identity:{recoveryEpoch:0,controlEpoch:0}}};
  });
  try {
    const created=await f.call('goal.create',{objective:'Keep native restored Goal unchanged'});
    const target=await f.call('session.info');
    await f.call('goal.update',{status:'blocked',reason:'Public fixture history after the target'});
    await writeFile(path,'{"epoch":1}');
    await f.call('session.navigate',{targetId:target.leafId});await wait(160);
    const held=await f.call('session.info');
    assert.equal(held.restoreHold.active,true);
    assert.equal(held.leafId,target.leafId);
    assert.equal(held.nativeGoal.goal.goalId,created.goal.goalId);
    assert.equal(held.nativeGoal.goal.status,'active');
    assert.equal(f.requests.length,0);
    assert.equal(f.events.filter(e=>e.event==='recovery.authority.denied').length,0,'Goal delivery must be held before provider admission throws');
    assert.equal(f.events.filter(e=>e.event==='sdk'&&e.native?.type==='agent_end').length,0);
    await f.call('control.rebind',{identity:{recoveryEpoch:1,controlEpoch:1},ledger:held.ledger,restoreHold:true});
    const resumed=await f.call('prompt',{text:'Continue original task.',resumeRestored:true});
    assert.equal(resumed.nativeGoal.goal.status,'complete');assert.equal(f.requests.length,2);
  } finally {await f.close();}
});


test('native turn-end checkpoint hook sees the original Goal persisted usage before taking its point', {timeout:30000},async()=>{
  const f=await fixture([
    {tool:'write',args:{path:'checkpoint.txt',content:'actual tool bytes'}},
    {tool:'update_goal',args:{status:'complete'}},{text:'Task complete.'}
  ],{maxContinuations:0},undefined,async dir=>{
    const goalState=resolve('node_modules/pi-codex-goal/src/state.ts');
    const commands=resolve('../../../baseline/contextfs/extensions/pi/src/commands.ts');
    const extension=join(dir,'native-checkpoint-order.ts');
    await writeFile(extension,`import {reconstructGoal} from ${JSON.stringify(goalState)};
import {appendCheckpointEntry} from ${JSON.stringify(commands)};
export default function(pi) {
  let mutated=false;
  pi.on('tool_execution_end',e=>{if(e.toolName==='write') mutated=true;});
  // Same turn_end boundary as the fixed ContextFS extension. Only native ctl
  // is a stub: capture exactly the persisted public state its CP would pair.
  pi.on('turn_end',(e,ctx)=>{
    if(!mutated)return;mutated=false;
    const branch=ctx.sessionManager.getBranch();
    const goal=reconstructGoal(branch).goal;
    pi.appendEntry('native-checkpoint-observation',{goal,leaf:ctx.sessionManager.getLeafId(),turn:e.turnIndex});
    appendCheckpointEntry(pi,{id:'stub-native-point',label:'write',commitHash:'${'a'.repeat(64)}',sessionId:ctx.sessionManager.getSessionId(),turnIndex:e.turnIndex,trigger:'tool',timestamp:Date.now()});
  });
}`);
    return {config:{extensions:[extension]}};
  });
  try {
    const created=await f.call('goal.create',{objective:'Preserve native point and Goal accounting order'});
    const result=await f.call('prompt',{text:'Write and finish the original task.'});
    assert.equal(result.nativeGoal.goal.status,'complete');
    const info=await f.call('session.info');
    const observations=info.entries.filter(e=>e.customType==='native-checkpoint-observation');
    assert.equal(observations.length,1);
    assert.equal(observations[0].data.goal.goalId,created.goal.goalId);
    assert.equal(observations[0].data.goal.usage.tokensUsed,18,'native point must observe the real completed first response accounting, not the prior zero-token Goal');
    assert.equal(observations[0].data.goal.status,'active');
    const observedAt=info.entries.indexOf(observations[0]);
    assert.ok(info.entries.slice(0,observedAt).some(e=>e.customType==='pi-codex-goal'&&e.data.kind==='usage'&&e.data.usage.tokensUsed===18));
    const cp=info.entries.find(e=>e.customType==='agentvfs_checkpoint'&&e.data.checkpointId==='stub-native-point');
    assert.ok(cp);assert.ok(info.entries.indexOf(cp)>observedAt);
    assert.equal(f.requests.length,3);
  } finally {await f.close();}
});
