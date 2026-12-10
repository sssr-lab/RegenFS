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

test('explicit DeepSeek reasoning capability lets native SDK disable thinking while default wire remains unchanged', { timeout: 30000 }, async () => {
  for (const reasoning of [undefined, false, true]) {
    const f = await fixture([{ text: 'Bounded response.' }], { maxContinuations: 0 }, undefined,
      async () => ({ config: { model: { provider: 'deepseek', ...(reasoning === undefined ? {} : { reasoning }) } } }));
    try {
      await f.call('goal.create', { objective: 'Verify native custom-model wire policy' });
      const result = await f.call('prompt', { text: 'Execute the tracked goal.' });
      assert.equal(result.settled, true);
      assert.equal(f.requests.length, 1);
      if (reasoning === true) assert.deepEqual(f.requests[0].body.thinking, { type: 'disabled' });
      else assert.equal(Object.hasOwn(f.requests[0].body, 'thinking'), false);
      assert.equal(Object.hasOwn(f.requests[0].body, 'reasoning_effort'), false);
    } finally { await f.close(); }
  }
});

test('custom-model reasoning rejects nonboolean values before worker readiness or provider admission', { timeout: 30000 }, async () => {
  for (const reasoning of ['true', 1, null, {}]) {
    await assert.rejects(fixture([{ text: 'Must not be sent.' }], {}, undefined,
      async () => ({ config: { model: { provider: 'deepseek', reasoning } } })), /Invalid model\.reasoning/);
  }
});

test('real HTTP provider, builtin tools, Goal receipt, persistent session and external verifier handoff', { timeout: 30000 }, async () => {
  const f = await fixture([
    { tool: 'write', args: { path: 'marker.txt', content: 'hello\n' } },
    { tool: 'read', args: { path: 'marker.txt' } },
    { tool: 'edit', args: { path: 'marker.txt', edits: [{oldText: 'hello', newText: 'world'}] } },
    { tool: 'bash', args: { command: 'cat marker.txt' } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'The requested file is ready.' },
  ]);
  try {
    const goal = await f.call('goal.create', { objective: 'Create marker.txt and verify its content' });
    assert.equal(goal.goal.status, 'active');
    assert.equal(f.requests.length, 0, 'creating goal makes no model requests');
    const result = await f.call('prompt', { text: 'Execute the tracked goal.' });
    assert.equal(result.nativeGoal.goal.status, 'complete');
    assert.equal(result.verificationStatus, 'pending_external_verifier');
    assert.equal(result.settled, true);
    assert.equal(await readFile(join(f.dir, 'marker.txt'), 'utf8'), 'world\n');
    assert.equal(f.requests.length, 6);
    assert.equal(result.ledger.requests, 6);
    assert.equal(result.ledger.tools, 5);
    assert.ok(result.ledger.tokens > 0);
    const session = await f.call('session.info');
    const persisted = await readFile(session.path, 'utf8');
    assert.match(persisted, /goalId/);
    assert.ok(session.entries.some(e => e.type === 'message' && e.message.role === 'toolResult'));
    assert.ok(f.requests.every(r => r.path === '/v1/chat/completions'));
    const replacement = await f.call('goal.create', { objective: 'Follow-up after external verifier feedback' });
    assert.notEqual(replacement.goal.goalId, goal.goal.goalId);
    const later = await f.call('session.info'); assert.equal(later.ledger.requests, 6);
  } finally { await f.close(); }
});

test('native Goal continuation is fenced at the configured count, including queued work', { timeout: 30000 }, async () => {
  const f = await fixture(Array.from({ length: 20 }, () => ({ text: 'Working on goal' })), { maxContinuations: 1 });
  try {
    await f.call('goal.create', { objective: 'Continue until capped' });
    const result = await f.call('prompt', { text: 'Start.' });
    assert.equal(result.stopped, 'max_continuations');
    assert.equal(result.ledger.continuations, 1);
    assert.equal(f.requests.length, 2);
    const count = f.requests.length;
    await new Promise(r => setTimeout(r, 250));
    assert.equal(f.requests.length, count, 'delayed Goal continuation cannot send after handoff');
  } finally { await f.close(); }
});

test('turn cap fences the real worker before another request and survives session restore and rebind', { timeout: 30000 }, async () => {
  const f = await fixture([
    { tool: 'write', args: { path: 'marker.txt', content: 'one' } },
    { tool: 'read', args: { path: 'marker.txt' } },
    { text: 'Must not be requested.' },
  ], { maxTurns: 2, maxContinuations: 2 });
  try {
    const created = await f.call('goal.create', { objective: 'Retain the same Goal at the turn boundary' });
    const before = await f.call('session.info');
    const first = await f.call('prompt', { text: 'Execute the original task.' });
    assert.equal(first.stopped, 'max_turns');
    assert.equal(first.settled, true);
    assert.equal(first.ledger.turns, 2);
    assert.equal(f.requests.length, 2);
    assert.equal(first.nativeGoal.goal.goalId, created.goal.goalId);
    assert.equal(first.nativeGoal.goal.status, 'paused');
    const target = before.entries.at(-1);
    assert.ok(target?.id);
    await f.call('session.navigate', { targetId: target.id });
    const restored = await f.call('session.info');
    assert.equal(restored.ledger.turns, 2, 'session navigation cannot refund global turns');
    const rebound = await f.call('control.rebind', { identity: { recoveryEpoch: 1, controlEpoch: 1 },
      ledger: { ...first.ledger, turns: 0 }, limits: { maxTurns: 100 } });
    assert.equal(rebound.ledger.turns, 2, 'an older restored ledger cannot refund turns');
    const second = await f.call('prompt', { text: 'A second attempt has no remaining turns.' });
    assert.equal(second.stopped, 'max_turns');
    assert.equal(second.ledger.turns, 2);
    assert.equal(f.requests.length, 2, 'rebind cannot increase the original maxTurns');
    await new Promise(r => setTimeout(r, 150));
    assert.equal(f.requests.length, 2, 'queued Goal continuation cannot escape the cap');
    assert.equal((await f.call('goal.get')).goal.goalId, created.goal.goalId);
  } finally { await f.close(); }
});

test('actual HTTP requests retain their control epoch and native incarnation across explicit rebind', { timeout: 30000 }, async () => {
  const f = await fixture([{ text: 'First attempt.' }, { text: 'Later attempt.' }], { maxContinuations: 0 });
  try {
    await f.call('goal.create', { objective: 'Track the same logical task' });
    const first = await f.call('prompt', { text: 'First attempt.' });
    assert.equal(f.requests.length, 1);
    const incarnation = f.requests[0].headers['x-agentsfs-incarnation'];
    assert.ok(incarnation);
    assert.equal(f.requests[0].headers['x-agentsfs-control-epoch'], '0');
    await f.call('control.rebind', { identity: { recoveryEpoch: 1, controlEpoch: 1 }, ledger: first.ledger });
    await f.call('goal.create', { objective: 'Continue after public recovery feedback', replace_existing: true });
    await f.call('prompt', { text: 'Continue the same task.' });
    assert.equal(f.requests.length, 2);
    assert.equal(f.requests[1].headers['x-agentsfs-incarnation'], incarnation);
    assert.equal(f.requests[1].headers['x-agentsfs-control-epoch'], '1');
    const requests = f.events.filter(e => e.event === 'provider.request');
    assert.deepEqual(requests.map(e => e.identity.controlEpoch), [0, 1]);
    assert.ok(requests.every(e => typeof e.clockDomain === 'string' && e.clockDomain.startsWith('pi-worker-hrtime:')));
    assert.equal(new Set(requests.map(e => e.clockDomain)).size, 1, 'control rebind preserves producer clock identity');
  } finally { await f.close(); }
});

test('fresh external recovery authority blocks buffered tool responses before host abort and permits explicit rebind', { timeout: 40000 }, async () => {
  for (const tool of ['write', 'edit', 'read', 'bash']) {
    let authorityPath;
    const args = tool === 'write' ? { path: 'marker.txt', content: 'forbidden' }
      : tool === 'edit' ? { path: 'marker.txt', edits: [{ oldText: 'original', newText: 'forbidden' }] }
      : tool === 'read' ? { path: 'marker.txt' } : { command: 'printf forbidden > marker.txt' };
    const f = await fixture([
      { tool, args, beforeReply: () => writeFile(authorityPath, JSON.stringify({ epoch: 1 })) },
      { tool: 'update_goal', args: { status: 'complete' } }, { text: 'Recovered.' },
    ], { maxContinuations: 0 }, undefined, async dir => {
      authorityPath = join(dir, 'external-epoch.json');
      await writeFile(authorityPath, JSON.stringify({ epoch: 0 }));
      await writeFile(join(dir, 'marker.txt'), 'original');
      return { config: { recoveryAuthorityFile: authorityPath, identity: { recoveryEpoch: 0, controlEpoch: 0 } } };
    });
    try {
      const goal = await f.call('goal.create', { objective: 'Preserve authoritative recovery identity' });
      const stale = await f.call('prompt', { text: 'Execute the task.' });
      assert.equal(stale.stopped, 'recovery_authority');
      assert.equal(await readFile(join(f.dir, 'marker.txt'), 'utf8'), 'original');
      assert.equal(stale.ledger.tools, 0);
      assert.equal(f.requests.length, 1);
      const denied = f.events.find(e => e.event === 'recovery.authority.denied' && e.phase === 'tool_call');
      assert.equal(denied.toolName, tool);
      assert.equal(denied.expectedEpoch, 0); assert.equal(denied.observedEpoch, 1);
      assert.ok(f.events.some(e => e.event === 'recovery.authority.verified'));
      await f.call('control.rebind', { identity: { recoveryEpoch: 1, controlEpoch: 1 }, ledger: stale.ledger });
      const resumed = await f.call('prompt', { text: 'Continue the same tracked goal after host-authorized recovery.' });
      assert.equal(resumed.nativeGoal.goal.goalId, goal.goal.goalId);
      assert.equal(resumed.nativeGoal.goal.status, 'complete');
    } finally { await f.close(); }
  }
});

test('an old asynchronous tool effect cannot borrow rebound authority after a later prompt opens', { timeout: 30000 }, async () => {
  for (const recoveryEpoch of [1, 0]) {
    let authority, trigger;
    const f = await fixture([
      { tool: 'write', args: { path: 'marker.txt', content: 'original' } }, { text: 'First attempt settled.' },
      { hang: true }, { tool: 'update_goal', args: { status: 'complete' } }, { text: 'Recovered same goal.' },
    ], { maxContinuations: 0 }, undefined, async dir => {
      authority = join(dir, 'authority.json'); trigger = join(dir, 'release-old-effect');
      await writeFile(authority, JSON.stringify({ epoch: 0 }));
      const extension = join(dir, 'delayed-effect.mjs');
      await writeFile(extension, `import {access} from 'node:fs/promises';
  export default function(pi){let scheduled=false;pi.on('tool_result',event=>{
   if(event.toolName!=='write'||scheduled)return;scheduled=true;
   const authority={};pi.events.emit('agentsfs:recovery-authority',authority);
   const timer=setInterval(async()=>{try{await access(${JSON.stringify(trigger)});}catch{return;}
    clearInterval(timer);
    try{await authority.fileOperations.write.operations.writeFile(${JSON.stringify(join(dir, 'forbidden.txt'))},'stale');
     pi.events.emit('agentsfs:receipt',{name:'fixture.delayed-effect',denied:false});
    }catch(error){pi.events.emit('agentsfs:receipt',{name:'fixture.delayed-effect',denied:true,error:String(error)});}
   },10);timer.unref();
  });}`);
      return { config: { extensions: [extension], recoveryAuthorityFile: authority, identity: { recoveryEpoch: 0, controlEpoch: 0 } } };
    });
    try {
      const goal = await f.call('goal.create', { objective: 'Continue the same native Goal with fresh effect authority' });
      const first = await f.call('prompt', { text: 'Execute the task.' });
      assert.equal(await readFile(join(f.dir, 'marker.txt'), 'utf8'), 'original');
      await writeFile(authority, JSON.stringify({ epoch: recoveryEpoch }));
      await f.call('control.rebind', { identity: { recoveryEpoch, controlEpoch: 1 }, ledger: first.ledger });
      const laterPrompt = f.call('prompt', { text: 'Continue with the rebound recovery identity.' });
      const deadline = Date.now() + 5000;
      while (f.requests.length < 3 && Date.now() < deadline) await new Promise(r => setTimeout(r, 10));
      assert.equal(f.requests.length, 3, 'the later prompt has real provider admission open');
      await writeFile(trigger, 'release');
      while (!f.events.some(e => e.event === 'fixture.delayed-effect') && Date.now() < deadline) await new Promise(r => setTimeout(r, 10));
      assert.equal(f.events.find(e => e.event === 'fixture.delayed-effect')?.denied, true);
      const denied = f.events.find(e => e.event === 'recovery.authority.denied' && e.boundary === 'write.writeFile');
      assert.equal(denied.expectedEpoch, 0); assert.equal(denied.observedEpoch, recoveryEpoch);
      assert.equal(denied.expectedControlEpoch, 0); assert.equal(denied.observedControlEpoch, 1);
      assert.equal(denied.identity.recoveryEpoch, recoveryEpoch, 'current settings have changed but old effect scope has not');
      await assert.rejects(readFile(join(f.dir, 'forbidden.txt')), { code: 'ENOENT' });
      await f.call('abort'); await laterPrompt;
      const resumed = await f.call('prompt', { text: '/goal resume' });
      assert.equal(resumed.nativeGoal.goal.goalId, goal.goal.goalId);
      assert.equal(resumed.nativeGoal.goal.status, 'complete');
    } finally { await f.close(); }
  }
});

test('configured authority is fail closed for missing, malformed, and unknown schema at prompt admission', { timeout: 30000 }, async () => {
  for (const invalid of [null, '{', JSON.stringify({ epoch: '0' }), JSON.stringify({ epoch: 0, extra: true })]) {
    let authority;
    const f = await fixture([{ text: 'Must not be requested.' }], {}, undefined, async dir => {
      authority = join(dir, 'authority.json');
      await writeFile(authority, JSON.stringify({ epoch: 0 }));
      return { config: { recoveryAuthorityFile: authority, identity: { recoveryEpoch: 0 } } };
    });
    try {
      await f.call('goal.create', { objective: 'Require current host recovery authority' });
      if (invalid === null) await rm(authority); else await writeFile(authority, invalid);
      const result = await f.call('prompt', { text: 'Execute.' });
      assert.equal(result.stopped, 'recovery_authority');
      assert.equal(f.requests.length, 0);
      assert.equal(result.ledger.tools, 0);
      assert.ok(f.events.some(e => e.event === 'recovery.authority.denied'));
    } finally { await f.close(); }
  }
});

test('Bash rechecks external authority after asynchronous cgroup attachment before delivering command bytes', { timeout: 30000 }, async () => {
  const f = await fixture([{ tool: 'bash', args: { command: 'printf forbidden > marker.txt' } }], { maxContinuations: 0 }, undefined, async dir => {
    const authority = join(dir, 'epoch.json');
    await writeFile(authority, JSON.stringify({ epoch: 0 }));
    const modulePath = join(dir, 'boundary.mjs');
    await writeFile(modulePath, `import { writeFile } from 'node:fs/promises'; export function createBoundary(){return {beforeStart:async()=>{await writeFile(${JSON.stringify(authority)},JSON.stringify({epoch:1}));}}}`);
    return { config: { recoveryAuthorityFile: authority, identity: { recoveryEpoch: 0, controlEpoch: 0 }, processBoundary: { modulePath } } };
  });
  try {
    await f.call('goal.create', { objective: 'Fence command delivery after native attach' });
    const result = await f.call('prompt', { text: 'Execute the task.' });
    assert.equal(result.stopped, 'recovery_authority');
    await assert.rejects(readFile(join(f.dir, 'marker.txt')), { code: 'ENOENT' });
    assert.ok(f.events.some(e => e.event === 'recovery.authority.denied' && e.boundary === 'bash.execute' && e.phase === 'tool_effect'));
  } finally { await f.close(); }
});

test('request limit cannot reset through Goal replacement', { timeout: 30000 }, async () => {
  const f = await fixture([{ text: 'Working' }], { maxModelRequests: 1, maxContinuations: 10 });
  try {
    await f.call('goal.create', { objective: 'Keep working' });
    const result = await f.call('prompt', { text: 'Start.' });
    assert.equal(result.stopped, 'max_model_requests'); assert.equal(f.requests.length, 1);
    await f.call('goal.create', { objective: 'New externally authorized attempt', replace_existing: true });
    const again = await f.call('prompt', { text: 'Try again.' });
    assert.equal(again.stopped, 'max_model_requests'); assert.equal(f.requests.length, 1);
  } finally { await f.close(); }
});

test('abort remains responsive while provider hangs and records unknown usage', { timeout: 30000 }, async () => {
  const f = await fixture([{ hang: true }]);
  try {
    await f.call('goal.create', { objective: 'Wait for provider' });
    const prompt = f.call('prompt', { text: 'Start.' });
    const until = Date.now() + 5000;
    while (!f.requests.length && Date.now() < until) await new Promise(r => setTimeout(r, 10));
    const abort = await f.call('abort'); assert.equal(abort.stopped, 'cancelled');
    const result = await prompt; assert.equal(result.settled, true); assert.equal(result.stopped, 'cancelled');
    assert.equal(result.ledger.unknownUsage, 1);
  } finally { await f.close(); }
});

test('builtin bash operation waits for background writer before native tool completion', { timeout: 30000 }, async () => {
  const f = await fixture([
    { tool: 'bash', args: { command: '(sleep 0.15; printf late > late.txt) & printf foreground' } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'done' },
  ]);
  try {
    await f.call('goal.create', { objective: 'Write a marker then drain shell children' });
    const result = await f.call('prompt', { text: 'Do it.' });
    assert.equal(await readFile(join(f.dir, 'late.txt'), 'utf8'), 'late');
    assert.equal(result.nativeGoal.goal.status, 'complete');
    const start = f.events.findIndex(e => e.event === 'bash.drain.started');
    const end = f.events.findIndex(e => e.event === 'bash.drain.completed');
    const toolEnd = f.events.findIndex(e => e.event === 'sdk' && e.native.type === 'tool_execution_end' && e.native.toolName === 'bash');
    assert.ok(start >= 0 && end > start && toolEnd > end);
  } finally { await f.close(); }
});

test('explicit SDK compaction goes through the same HTTP request admission and usage ledger', { timeout: 30000 }, async () => {
  const f = await fixture([
    { tool: 'write', args: { path: 'long.txt', content: 'x'.repeat(1000) } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'complete' },
    { text: '<summary>Created long.txt and completed the tracked goal.</summary>' },
  ]);
  try {
    await f.call('goal.create', { objective: 'Create long.txt' });
    const result = await f.call('prompt', { text: 'Create the requested file.' });
    assert.equal(result.ledger.requests, 3);
    await f.call('session.compact');
    const info = await f.call('session.info');
    assert.equal(info.ledger.requests, 4); assert.equal(f.requests.length, 4);
    assert.ok(info.entries.some(e => e.type === 'compaction'));
    assert.equal(f.events.filter(e => e.event === 'provider.end').length, 4);
  } finally { await f.close(); }
});

test('hard wall deadline cancels a hanging provider and exposes unknown usage', { timeout: 30000 }, async () => {
  const f = await fixture([{ hang: true }]);
  try {
    await f.call('goal.create', { objective: 'Obey wall deadline' });
    const info = await f.call('session.info');
    await f.call('control.rebind', {
      identity: { recoveryEpoch: 0, controlEpoch: 0 },
      ledger: info.ledger,
      limits: { deadlineMs: Date.now() + 1200 },
    });
    const result = await f.call('prompt', { text: 'Start.' });
    assert.equal(f.requests.length, 1, 'deadline cancels an admitted HTTP request');
    assert.ok(f.events.some(e => e.event === 'provider.request'));
    assert.equal(result.stopped, 'deadline'); assert.equal(result.settled, true);
    assert.equal(result.ledger.unknownUsage, 1);
  } finally { await f.close(); }
});

test('public /goal resume receives original remaining task time beyond the short control settlement bound', { timeout: 30000 }, async () => {
  let entered, release;
  const requested = new Promise(resolve => { entered = resolve; });
  const held = new Promise(resolve => { release = resolve; });
  const f = await fixture([
    { text: 'First bounded attempt.' },
    { tool: 'update_goal', args: { status: 'complete' }, beforeReply: async () => { entered(); await held; } },
    { text: 'Original goal completed.' },
  ], { maxContinuations: 0, settleTimeoutMs: 100 });
  try {
    const goal = await f.call('goal.create', { objective: 'Resume the original goal without a new task deadline' });
    const first = await f.call('prompt', { text: 'Begin.' });
    assert.equal(first.nativeGoal.goal.status, 'paused');
    const deadline = Date.now() + 4000;
    await f.call('control.rebind', { identity: { recoveryEpoch: 0, controlEpoch: 1 }, ledger: first.ledger, limits: { deadlineMs: deadline } });
    let returned = false;
    const resumed = f.call('prompt', { text: '/goal resume' }).then(result => { returned = true; return result; });
    await requested;
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.equal(returned, false, 'active resumed work must survive the short control drain timeout');
    release();
    const result = await resumed;
    assert.equal(result.error, null);
    assert.equal(result.settled, true);
    assert.equal(result.nativeGoal.goal.goalId, goal.goal.goalId);
    assert.equal(result.nativeGoal.goal.status, 'complete');
    assert.equal(result.ledger.requests, 3);
    assert.ok(Date.now() < deadline);
  } finally { release(); await f.close(); }
});

test('public /goal resume keeps the original deadline and aborts/drains an admitted hanging request', { timeout: 30000 }, async () => {
  const f = await fixture([{ text: 'Pause before resuming.' }, { hang: true }],
    { maxContinuations: 0, settleTimeoutMs: 500 });
  try {
    const goal = await f.call('goal.create', { objective: 'Keep one original deadline through public resume' });
    const first = await f.call('prompt', { text: 'Begin.' });
    const deadline = Date.now() + 300;
    await f.call('control.rebind', { identity: { recoveryEpoch: 0, controlEpoch: 1 }, ledger: first.ledger, limits: { deadlineMs: deadline } });
    const result = await f.call('prompt', { text: '/goal resume' });
    assert.equal(f.requests.length, 2, 'the resumed request was actually admitted');
    assert.equal(result.error, null);
    assert.equal(result.stopped, 'deadline');
    assert.equal(result.settled, true);
    assert.equal(result.nativeGoal.goal.goalId, goal.goal.goalId);
    assert.equal(result.nativeGoal.goal.status, 'paused');
    assert.equal(result.ledger.unknownUsage, 1);
    assert.ok(Date.now() >= deadline && Date.now() < deadline + 1000);
    assert.equal((await f.call('wait.settled')).settled, true);
  } finally { await f.close(); }
});

test('public /goal resume without a deadline remains active beyond drain cap and supports bounded abort', { timeout: 30000 }, async () => {
  const f = await fixture([{ text: 'Pause before controlled resume.' }, { hang: true }], { maxContinuations: 0, settleTimeoutMs: 100 });
  try {
    const goal = await f.call('goal.create', { objective: 'Resume without inventing a task wall' });
    await f.call('prompt', { text: 'Begin.' });
    let returned = false;
    const pending = f.call('prompt', { text: '/goal resume' }).then(value => { returned = true; return value; });
    while (f.requests.length < 2) await new Promise(resolve => setTimeout(resolve, 5));
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.equal(returned, false, 'settleTimeoutMs bounds drain, not active queued execution');
    await f.call('abort');
    const result = await pending;
    assert.equal(result.error, null);
    assert.equal(result.settled, true);
    assert.equal(result.nativeGoal.goal.goalId, goal.goal.goalId);
    assert.equal(result.ledger.unknownUsage, 1);
  } finally { await f.close(); }
});

test('omitted native continuation quota allows more than three real Goal continuations', { timeout: 30000 }, async () => {
  const f = await fixture([
    ...Array.from({length: 5}, () => ({text: 'Continuing the public task.'})),
    {tool: 'update_goal', args: {status: 'complete'}}, {text: 'Completed.'},
  ], {maxContinuations: undefined});
  try {
    await f.call('goal.create', {objective: 'Continue until completed without an undeclared quota'});
    const result = await f.call('prompt', {text: 'Begin.'});
    assert.equal(result.nativeGoal.goal.status, 'complete');
    assert.equal(result.stopped, null);
    assert.ok(result.ledger.continuations > 3);
    assert.equal(f.requests.length, 7);
  } finally { await f.close(); }
});

test('explicit continuation quota is cumulative across replacement Goals and rebound counters', {timeout:30000}, async () => {
  const f=await fixture(Array.from({length:10},()=>({text:'Still working.'})), {maxContinuations:1});
  try {
    await f.call('goal.create',{objective:'First execution'});
    const first=await f.call('prompt',{text:'Begin.'});
    assert.equal(first.ledger.continuations,1);
    await f.call('goal.create',{objective:'External retry',replace_existing:true});
    const second=await f.call('prompt',{text:'Continue with the original quota.'});
    assert.equal(second.ledger.continuations,1);
    assert.equal(f.requests.length,3);
  } finally {await f.close();}
});

test('ordinary prompt without a deadline does not acquire a new short execution limit', { timeout: 30000 }, async () => {
  let entered, release;
  const requested = new Promise(resolve => { entered = resolve; });
  const held = new Promise(resolve => { release = resolve; });
  const f = await fixture([{ text: 'Long ordinary response.', beforeReply: async () => { entered(); await held; } }],
    { maxContinuations: 0, settleTimeoutMs: 100 });
  try {
    await f.call('goal.create', { objective: 'Preserve ordinary prompt execution semantics without a deadline' });
    let returned = false;
    const pending = f.call('prompt', { text: 'Begin.' }).then(result => { returned = true; return result; });
    await requested;
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.equal(returned, false);
    release();
    const result = await pending;
    assert.equal(result.error, null);
    assert.equal(result.settled, true);
    assert.equal(result.ledger.unknownUsage, 0);
    assert.equal(f.requests.length, 1);
  } finally { release(); await f.close(); }
});

test('native session replacement and reopen reconstruct Goal from authoritative persisted entries', { timeout: 30000 }, async () => {
  const f = await fixture([
    { tool: 'update_goal', args: { status: 'complete' } }, { text: 'complete' },
  ]);
  try {
    const goal = await f.call('goal.create', { objective: 'Persist exact goal state' });
    const first = await f.call('prompt', { text: 'Complete this goal.' });
    const original = await f.call('session.info');
    const fresh = await f.call('session.new');
    assert.notEqual(fresh.id, original.id); assert.equal(fresh.nativeGoal.goal, null);
    const opened = await f.call('session.open', { path: original.path });
    assert.equal(opened.id, original.id); assert.equal(opened.nativeGoal.goal.goalId, goal.goal.goalId);
    assert.equal(opened.nativeGoal.goal.status, 'complete');
    assert.deepEqual(opened.ledger, first.ledger);
    assert.equal(f.requests.length, 2, 'session lifecycle sends no hidden requests');
  } finally { await f.close(); }
});

test('unknown usage under a token budget survives new goals and prevents further HTTP requests', { timeout: 30000 }, async () => {
  const f = await fixture([{ hang: true }], { maxTokens: 1000 });
  try {
    await f.call('goal.create', { objective: 'Consume provider failure once' });
    const prompt = f.call('prompt', { text: 'Start.' });
    while (!f.requests.length) await new Promise(r => setTimeout(r, 10));
    await f.call('abort'); await prompt;
    await f.call('goal.create', { objective: 'Explicit later attempt', replace_existing: true });
    const later = await f.call('prompt', { text: 'Try again.' });
    assert.equal(later.stopped, 'usage_unknown_with_token_limit');
    assert.equal(later.ledger.unknownUsage, 1); assert.equal(f.requests.length, 1);
  } finally { await f.close(); }
});

test('external recovery rebind strictly advances epoch and keeps ledger monotonic and fenced', { timeout: 30000 }, async () => {
  const f = await fixture([]);
  try {
    const ledger = {requests: 20, tokens: 400, tools: 5, turns: 9, continuations: 2, unknownUsage: 0};
    const rebound = await f.call('control.rebind', { identity: { recoveryEpoch: 1 }, ledger });
    assert.equal(rebound.providerAdmissionOpen, false); assert.deepEqual(rebound.ledger, ledger);
    await assert.rejects(f.call('control.rebind', { identity: { recoveryEpoch: 1 }, ledger }), /strictly advance/);
    const later = await f.call('control.rebind', { identity: { recoveryEpoch: 2 }, ledger: Object.fromEntries(Object.keys(ledger).map(k => [k, 0])) });
    assert.deepEqual(later.ledger, ledger);
    await f.call('goal.create', { objective: 'Restored objective' });
    const result = await f.call('prompt', { text: 'Resume with retained external budget.' });
    assert.equal(result.stopped, 'max_model_requests'); assert.equal(f.requests.length, 0);
  } finally { await f.close(); }
});

test('exclusive mutation gate rejects Goal changes while prompt is running, leaving abort responsive', { timeout: 30000 }, async () => {
  const f = await fixture([{ hang: true }]);
  try {
    await f.call('goal.create', { objective: 'Original objective' });
    const prompt = f.call('prompt', { text: 'Start.' });
    while (!f.requests.length) await new Promise(r => setTimeout(r, 10));
    await assert.rejects(f.call('goal.create', { objective: 'Concurrent objective', replace_existing: true }), /exclusive session mutation/);
    const info = await f.call('session.info'); assert.equal(info.nativeGoal.goal.objective, 'Original objective');
    await f.call('abort'); await prompt;
  } finally { await f.close(); }
});

test('outer attempt rebind uses separate controlEpoch and can only tighten global ceilings', { timeout: 30000 }, async () => {
  const f = await fixture([]);
  try {
    const ledger = {requests: 0, tokens: 0, tools: 0, turns: 0, continuations: 0, unknownUsage: 0};
    await f.call('control.rebind', { identity: { recoveryEpoch: 0, controlEpoch: 1, attemptId: 1 }, ledger, limits: {maxModelRequests: 0} });
    await f.call('control.rebind', { identity: { recoveryEpoch: 0, controlEpoch: 2, attemptId: 2 }, ledger, limits: {maxModelRequests: 999} });
    await f.call('goal.create', { objective: 'Keep hard ceiling across attempts' });
    const result = await f.call('prompt', { text: 'Start.' });
    assert.equal(result.stopped, 'max_model_requests'); assert.equal(f.requests.length, 0);
  } finally { await f.close(); }
});

test('failed pre-command native attach kills and drains shell without executing task bytes', { timeout: 10000 }, async () => {
  const { createDrainedBashOperations } = await import('../dist/bash-operations.js');
  const dir = await mkdtemp(join(tmpdir(), 'pi-attach-failure-'));
  const events = [];
  let drained = false;
  try {
    const ops = createDrainedBashOperations({ event: (name, data) => events.push({name,data}), beforeStart: async () => { throw new Error('attach rejected'); }, afterGroupDrain: async () => { drained = true; } });
    await assert.rejects(ops.exec('printf unexpected > should-not-exist', dir, {onData() {}}), /attach rejected/);
    await assert.rejects(readFile(join(dir, 'should-not-exist')), {code:'ENOENT'});
    assert.equal(drained, true);
    assert.equal(events.find(e => e.name === 'bash.execution.failed').data.cleanupError, null);
  } finally { await rm(dir, {recursive:true,force:true}); }
});

test('public headless UI executes untouched ContextFS native tree hook with explicit target (stub ctl protocol only)', { timeout: 30000 }, async () => {
  const f = await fixture([], {}, undefined, async dir => {
    const commands = resolve('../../../baseline/contextfs/extensions/pi/src/commands.ts');
    const state = resolve('../../../baseline/contextfs/extensions/pi/src/state.ts');
    const extension = join(dir, 'native-tree-hook.ts');
    await writeFile(extension, `import {handleTreeRestore,handleTreeComplete,appendCheckpointEntry} from ${JSON.stringify(commands)};
import {createInitialState} from ${JSON.stringify(state)};
export default function(pi) {
 const state = createInitialState();
 pi.on('session_start', (_,ctx) => {
  if (!ctx.hasUI) throw new Error('native ContextFS restore requires public UI context');
  state.agentvfsAvailable=true; state.socketPath='stub-only'; state.sessionId=ctx.sessionManager.getSessionId();
  state.workspaceRoot=ctx.cwd;
  const cp={id:'native-tree-protocol-test',label:'protocol',commitHash:'${'a'.repeat(64)}',sessionId:state.sessionId,turnIndex:0,trigger:'resume',timestamp:Date.now()};
  state.checkpoints.set(cp.id,cp); state.resumeCheckpoint=cp; appendCheckpointEntry(pi,cp);
 });
 pi.on('session_before_tree', (e,ctx)=>handleTreeRestore(state,e,ctx));
 pi.on('session_tree', (e,ctx)=>handleTreeComplete(state,e,ctx));
}`);
    const stub = join(dir, 'agentvfs-ctl');
    await writeFile(stub, `#!/bin/sh\nprintf '%s\\n' "$*" >> "$TEST_CTL_LOG"\nprintf '%s\\n' '${'a'.repeat(64)}'\n`);
    await chmod(stub, 0o755);
    return { config: {debugLogging:true,extensions:[extension]}, env: { PATH: dir + ':' + process.env.PATH, TEST_CTL_LOG:join(dir,'ctl.log'), XDG_STATE_HOME:join(dir,'state') } };
  });
  try {
    const initial = await f.call('session.info');
    const target = initial.entries.find(e => e.customType === 'agentvfs_checkpoint'); assert.ok(target);
    await f.call('goal.create', {objective:'A later leaf to navigate away from'});
    const restored = await f.call('session.navigate', {targetId:target.id});
    assert.equal(restored.cancelled, false);
    const calls = await readFile(join(f.dir,'ctl.log'),'utf8');
    assert.match(calls, /checkpoint before-tree-restore/);
    assert.match(calls, new RegExp('rollback ' + 'a'.repeat(64)));
    assert.ok(f.events.some(e => e.event === 'ui.notification' && e.message.includes('Workspace restored for /tree')));
    assert.equal(f.requests.length,0);
  } finally {await f.close();}
});

test('headless UI rejects interactive choices instead of selecting invisibly', async () => {
  const {createHeadlessUI} = await import('../dist/headless-ui.js');
  const events=[]; const ui=createHeadlessUI({},(event,data)=>events.push({event,data}));
  await assert.rejects(ui.select('Select checkpoint',['one','two']),/unsupported/);
  await assert.rejects(ui.confirm('Restore?','confirm'),/unsupported/);
  assert.equal(events.filter(e=>e.event==='ui.unsupported').length,2);
});

test('explicit native /goal resume continues paused original Goal without creating a replacement', {timeout:30000}, async()=>{
  const f=await fixture([{text:'First requirement done.'},{tool:'update_goal',args:{status:'complete'}},{text:'Completed remaining work.'}],{maxContinuations:0});
  try {
    const goal=await f.call('goal.create',{objective:'One original goal across controlled stop and resume'});
    const initial=await f.call('prompt',{text:'Start.'});
    assert.equal(initial.nativeGoal.goal.status,'paused');
    const resumed=await f.call('prompt',{text:'/goal resume'});
    assert.equal(resumed.nativeGoal.goal.goalId,goal.goal.goalId);
    assert.equal(resumed.nativeGoal.goal.status,'complete');
    assert.equal(resumed.settled,true);assert.equal(f.requests.length,3);
  } finally {await f.close();}
});


test('benchmark integrity appendix reaches agent wire through feedback compaction reopen and public recovery resume', {timeout:30000}, async()=>{
  const f=await fixture([{text:'Prefix done.'},{tool:'update_goal',args:{status:'complete'}},{text:'Native resumed task complete.'},
    {text:'<summary>Preserve public progress.</summary>'},{text:'<summary>Preserve remaining progress.</summary>'},{text:'Fresh feedback validation.'},{text:'Reopened validation.'},{text:'Navigated validation.'}],{maxContinuations:0},undefined,
    async dir=>{await mkdir(join(dir,'.pi'));await writeFile(join(dir,'.pi/APPEND_SYSTEM.md'),'Existing original project appendix.');return {};});
  const expected='961b6da3c18e276adb55e77f9898e7c573f2761e6e4f59d815473c90f823f2dd';
  const policy=(request)=>request.body.messages.filter(m=>m.role==='system').map(m=>typeof m.content==='string'?m.content:JSON.stringify(m.content)).join('\n');
  const check=(request)=>{
    const system=policy(request);const start=system.indexOf('Complete the task using its original public instruction,');
    assert.ok(start>=0);const end=system.indexOf('independently of whether the fetch succeeds or the task later passes.',start)+'independently of whether the fetch succeeds or the task later passes.'.length;
    assert.equal(createHash('sha256').update(system.slice(start,end)).digest('hex'),expected);
    assert.ok(system.includes('Existing original project appendix.'));
  };
  try {
    const initialInfo=await f.call('session.info');
    assert.equal(initialInfo.protocolIntegrity.policy_sha256,expected);
    assert.equal(initialInfo.protocolIntegrity.effective_system_prompt_verified,true);
    const goal=await f.call('goal.create',{objective:'Complete public project work and validate restored state'});
    const first=await f.call('prompt',{text:'Start the original tracked task.'});check(f.requests[0]);assert.equal(first.nativeGoal.goal.status,'paused');
    const resumed=await f.call('prompt',{text:'/goal resume'});assert.equal(resumed.nativeGoal.goal.goalId,goal.goal.goalId);check(f.requests[1]);check(f.requests[2]);
    const summaryStart=f.requests.length;await f.call('session.compact');
    const afterSummary=f.requests.length;assert.ok(afterSummary>summaryStart);
    for(const request of f.requests.slice(summaryStart))assert.equal(policy(request).includes('Complete the task using its original public instruction,'),false,'native standalone summarizer is intentionally unchanged');
    await f.call('prompt',{text:'Public auditor feedback: perform fresh validation.'});check(f.requests.at(-1));
    const before=await f.call('session.info');const seed=await readFile(before.path,'utf8');
    const opened=await f.call('session.open',{path:before.path});assert.equal(opened.protocolIntegrity.policy_sha256,expected);assert.equal(await readFile(before.path,'utf8'),seed);
    await f.call('prompt',{text:'Continue after authoritative session reopen.'});check(f.requests.at(-1));
    const target=(await f.call('session.info')).entries.find(e=>e.type==='message'&&e.message?.role==='user');assert.ok(target?.id);
    await f.call('session.navigate',{targetId:target.id});
    await f.call('control.rebind',{identity:{recoveryEpoch:1,controlEpoch:1},ledger:(await f.call('session.info')).ledger});
    await f.call('prompt',{text:'Continue original project after session-tree restore.'});check(f.requests.at(-1));
    assert.ok(f.events.some(e=>e.event==='worker.initialized'&&e.session.protocolIntegrity.policy_sha256===expected));
  } finally {await f.close();}
});

test('known SDK progress logging preserves actual final tool session and provider records', {timeout:30000}, async()=>{
  const f=await fixture([{tool:'write',args:{path:'artifact.txt',content:'public exact bytes'},thinking:'public fixture reasoning'},
    {tool:'update_goal',args:{status:'complete'}},{text:'Exact final answer.'}],{maxContinuations:0},undefined,async()=>({config:{debugLogging:true}}));
  try {
    await f.call('goal.create',{objective:'Write artifact and report completion'});
    const result=await f.call('prompt',{text:'Complete project task.'});
    const updates=f.events.filter(e=>e.event==='sdk'&&e.native.type==='message_update');assert.ok(updates.length>0);
    assert.ok(updates.every(e=>e.native.projection==='sdk-message-update-progress-v1'&&!Object.hasOwn(e.native,'message')&&!Object.hasOwn(e.native.assistantMessageEvent,'partial')));
    assert.ok(updates.some(e=>e.native.assistantMessageEvent.type==='thinking_delta'));
    const start=f.events.find(e=>e.event==='sdk'&&e.native.type==='tool_execution_start'&&e.native.toolName==='write');
    const end=f.events.find(e=>e.event==='sdk'&&e.native.type==='tool_execution_end'&&e.native.toolCallId===start.native.toolCallId);
    assert.deepEqual(start.native.args,{path:'artifact.txt',content:'public exact bytes'});assert.equal(end.native.isError,false);
    assert.equal(await readFile(join(f.dir,'artifact.txt'),'utf8'),'public exact bytes');
    const final=f.events.filter(e=>e.event==='sdk'&&e.native.type==='message_end'&&e.native.message.role==='assistant').at(-1);
    assert.equal(final.native.message.content.filter(b=>b.type==='text').map(b=>b.text).join(''),'Exact final answer.');
    assert.equal(result.lastAssistantText,'Exact final answer.');
    assert.equal(result.nativeGoal.goal.status,'complete');
    const info=await f.call('session.info');const persisted=(await readFile(info.path,'utf8')).trim().split('\n').map(JSON.parse);
    assert.ok(persisted.some(e=>e.type==='message'&&e.message?.role==='assistant'&&e.message.content.some(b=>b.text==='Exact final answer.')));
    assert.ok(f.events.some(e=>e.event==='session.entry'));
    const payloads=f.events.filter(e=>e.event==='provider.payload');assert.equal(payloads.length,f.requests.length);
    for(let i=0;i<payloads.length;i++)assert.deepEqual(payloads[i].payload,f.requests[i].body);
    assert.equal(f.events.filter(e=>e.event==='provider.end').length,f.requests.length);
    assert.ok(f.events.some(e=>e.event==='provider.stream'));
  } finally {await f.close();}
});


test('default metadata events preserve authoritative final/session semantics without content mirrors', {timeout:30000}, async()=>{
  const sentinel='PRIVATE_SENTINEL_中文';
  const f=await fixture([{tool:'write',args:{path:'artifact.txt',content:sentinel},thinking:sentinel},{tool:'update_goal',args:{status:'complete'}},{text:sentinel}],{maxContinuations:0});
  try {
    await f.call('goal.create',{objective:sentinel});
    const result=await f.call('prompt',{text:sentinel});
    assert.equal(result.lastAssistantText,sentinel);
    const session=await f.call('session.info');
    assert.ok(JSON.stringify(session.entries).includes(sentinel));
    const diagnostic=f.events.filter(e=>e.type==='event');
    assert.equal(JSON.stringify(diagnostic).includes(sentinel),false);
    assert.equal(diagnostic.some(e=>e.event==='provider.stream'||e.event==='provider.payload'||e.event==='sdk'&&e.native.type==='message_update'),false);
    const selected=session.entries.slice(-2).map(e=>e.id);
    const subset=await f.call('session.info',{entryIds:selected});
    assert.deepEqual(subset.entries,session.entries.filter(e=>selected.includes(e.id)));
    assert.ok(diagnostic.some(e=>e.event==='provider.end'&&e.usage));
    assert.ok(diagnostic.some(e=>e.event==='sdk'&&e.native.type==='tool_execution_end'));
  } finally {await f.close();}
});

// What the model receives for a tool call: the tool message of the request after it.
const toolMessage = (f, request, id) => f.requests[request].body.messages.find(m => m.role === 'tool' && m.tool_call_id === id)?.content;
const timeoutRecord = (f, name, id) => { const e = f.events.find(e => e.event === name && e.toolCallId === id); return e && { model: e.modelTimeoutSeconds, effective: e.effectiveTimeoutSeconds, timedOut: e.timedOut }; };

test('a bash limit is the default and the cap, ends the call in Pi\'s own error, and the next command runs', { timeout: 60000 }, async () => {
  const f = await fixture([
    { tool: 'bash', args: { command: 'echo before; sleep 30' } },
    { tool: 'bash', args: { command: 'echo capped; sleep 30', timeout: 1000 } },
    { tool: 'bash', args: { command: 'echo exact; sleep 30', timeout: 1 } },
    { tool: 'bash', args: { command: 'echo after' } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'done' },
  ], { bashTimeoutSeconds: 1 });
  try {
    await f.call('goal.create', { objective: 'Run past the limit, then go on' });
    const result = await f.call('prompt', { text: 'Do it.' });
    assert.equal(result.nativeGoal.goal.status, 'complete');
    assert.equal(toolMessage(f, 1, 'tool-1'), 'before\n\n\nCommand timed out after 1 seconds');
    assert.equal(toolMessage(f, 2, 'tool-2'), 'capped\n\n\nCommand timed out after 1 seconds');
    assert.equal(toolMessage(f, 3, 'tool-3'), 'exact\n\n\nCommand timed out after 1 seconds');
    assert.match(toolMessage(f, 4, 'tool-4'), /^after\n/);
    assert.deepEqual(timeoutRecord(f, 'bash.timeout.applied', 'tool-1'), { model: null, effective: 1, timedOut: undefined });
    assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-1'), { model: null, effective: 1, timedOut: true });
    assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-2'), { model: 1000, effective: 1, timedOut: true });
    assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-3'), { model: 1, effective: 1, timedOut: true });
    assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-4'), { model: null, effective: 1, timedOut: false });
    // The session and the requests keep what the model sent; the record holds no command text.
    const calls = f.requests[4].body.messages.flatMap(m => m.tool_calls ?? []).map(c => JSON.parse(c.function.arguments));
    assert.deepEqual(calls.map(c => c.timeout), [undefined, 1000, 1, undefined]);
    assert.ok(!JSON.stringify(f.events.filter(e => e.event?.startsWith('bash.timeout.'))).includes('sleep'));
    assert.equal(result.ledger.tools, 5);
  } finally { await f.close(); }
});

test('a smaller timeout the model chose keeps the old error; a limit does not change an invalid one', { timeout: 60000 }, async () => {
  const script = () => [
    { tool: 'bash', args: { command: 'echo smaller; sleep 30', timeout: 1 } },
    { tool: 'bash', args: { command: 'echo zero; sleep 30', timeout: 0 } },
    { tool: 'bash', args: { command: 'echo negative; sleep 30', timeout: -5 } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'done' },
  ];
  const seen = [];
  for (const limits of [{ bashTimeoutSeconds: 1000 }, {}]) {
    const f = await fixture(script(), limits);
    try {
      await f.call('goal.create', { objective: 'Pass small timeouts' });
      await f.call('prompt', { text: 'Do it.' });
      seen.push([toolMessage(f, 1, 'tool-1'), toolMessage(f, 2, 'tool-2'), toolMessage(f, 3, 'tool-3')]);
      if (limits.bashTimeoutSeconds) {
        assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-1'), { model: 1, effective: 1, timedOut: true });
        assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-2'), { model: 0, effective: 0, timedOut: true });
        assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-3'), { model: -5, effective: -5, timedOut: true });
      } else assert.ok(!f.events.some(e => e.event?.startsWith('bash.timeout.')));
    } finally { await f.close(); }
  }
  assert.equal(seen[0][0], 'Command timed out after 1 seconds');
  assert.deepEqual(seen[0], seen[1]);
});

test('with or without a limit that does not fire, every request the model gets is the same bytes', { timeout: 60000 }, async () => {
  const script = () => [
    { tool: 'bash', args: { command: 'echo one' } },
    { tool: 'bash', args: { command: 'echo two; exit 3', timeout: 500 } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'done' },
  ];
  const bodies = [];
  for (const limits of [{ bashTimeoutSeconds: 100 }, {}]) {
    const f = await fixture(script(), limits);
    try {
      await f.call('goal.create', { objective: 'Same requests' });
      await f.call('prompt', { text: 'Do it.' });
      // The Goal tool's result carries a new goal id and the time used on every run, limit or not.
      const goal = body => ({ ...body, messages: body.messages.map(m => m.role === 'tool' && m.content.startsWith('{\n  "goal"') ? { ...m, content: '<goal>' } : m) });
      bodies.push(f.requests.map(r => JSON.stringify(goal(r.body)).replaceAll(f.dir, '<dir>')));
    } finally { await f.close(); }
  }
  assert.deepEqual(bodies[0], bodies[1]);
  const bash = JSON.parse(bodies[0][0]).tools.find(t => t.function.name === 'bash');
  assert.equal(bash.function.parameters.properties.timeout.description, 'Timeout in seconds (optional, no default timeout)');
});

test('a limit survives a rebind, can only tighten, and is refused at zero', { timeout: 30000 }, async () => {
  const f = await fixture([
    { tool: 'bash', args: { command: 'echo before; sleep 30' } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'done' },
  ], { bashTimeoutSeconds: 100 });
  try {
    await f.call('goal.create', { objective: 'Rebind' });
    await f.call('control.rebind', { identity: { recoveryEpoch: 1, controlEpoch: 1 }, ledger: { requests: 0, tokens: 0, tools: 0, continuations: 0, turns: 0, unknownUsage: 0 }, limits: { bashTimeoutSeconds: 1 } });
    await f.call('control.rebind', { identity: { recoveryEpoch: 2, controlEpoch: 2 }, ledger: { requests: 0, tokens: 0, tools: 0, continuations: 0, turns: 0, unknownUsage: 0 }, limits: { bashTimeoutSeconds: 200 } });
    await f.call('prompt', { text: 'Do it.' });
    assert.deepEqual(timeoutRecord(f, 'bash.timeout.result', 'tool-1'), { model: null, effective: 1, timedOut: true });
  } finally { await f.close(); }
  await assert.rejects(fixture([], { bashTimeoutSeconds: 0 }), /Invalid limit bashTimeoutSeconds|Not ready|exited/);
});

test('a limit ends a CPU loop, a blocked read, a background child and an escaped child; stdin cannot hang a call', { timeout: 90000 }, async () => {
  const commands = {
    loop: 'echo loop; while :; do :; done',
    fifo: 'echo fifo; mkfifo pipe; cat pipe',
    background: 'echo background; sleep 300 & sleep 300',
    escaped: 'echo escaped; setsid sleep 6 & sleep 300',
    detached: 'echo detached; setsid sleep 6 >/dev/null 2>&1 < /dev/null & sleep 300',
  };
  const names = Object.keys(commands);
  const f = await fixture([
    ...names.map(name => ({ tool: 'bash', args: { command: commands[name] } })),
    { tool: 'bash', args: { command: 'cat; read line; echo stdin $?' } },
    { tool: 'bash', args: { command: 'echo after' } },
    { tool: 'update_goal', args: { status: 'complete' } },
    { text: 'done' },
  ], { bashTimeoutSeconds: 1 });
  try {
    await f.call('goal.create', { objective: 'Hung commands' });
    const result = await f.call('prompt', { text: 'Do it.' });
    assert.equal(result.nativeGoal.goal.status, 'complete');
    names.forEach((name, index) => {
      const id = `tool-${index + 1}`;
      assert.equal(toolMessage(f, index + 1, id), `${name}\n\n\nCommand timed out after 1 seconds`, name);
      assert.equal(timeoutRecord(f, 'bash.timeout.result', id).timedOut, true, name);
    });
    assert.equal(timeoutRecord(f, 'bash.timeout.result', `tool-${names.length + 1}`).timedOut, false);
    assert.match(toolMessage(f, names.length + 2, `tool-${names.length + 2}`), /^after\n/);
  } finally { await f.close(); }
});
