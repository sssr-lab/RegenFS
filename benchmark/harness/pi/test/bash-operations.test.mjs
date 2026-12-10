import dc from 'node:diagnostics_channel';
import { test, afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createDrainedBashOperations, linuxGroupAlive, parseLinuxProcessStat } from '../dist/bash-operations.js';

afterEach(() => mock.restoreAll());

function stat(pid, group, state = 'S', comm = 'fixture') {
  return `${pid} (${comm}) ${[state, '1', String(group), ...Array(47).fill('0')].join(' ')}\n`;
}
function proc(entries, rows) {
  mock.method(fs, 'readdir', async directory => {
    assert.equal(directory, '/proc'); return entries;
  });
  mock.method(fs, 'readFile', async name => {
    if (name === '/proc/self/stat') return stat(process.pid, 1);
    const value = rows[name];
    if (value instanceof Error) throw value;
    assert.equal(typeof value, 'string', name); return value;
  });
}

test('Linux stat parser uses final closing parenthesis and validates PID, group and state', () => {
  assert.deepEqual(parseLinuxProcessStat(stat(101, 202, 'S', 'space ) paren (\nnewline)'), 101), { state: 'S', group: 202 });
  assert.deepEqual(parseLinuxProcessStat(stat(101, 0), 101), { state: 'S', group: 0 });
  for (const bad of [stat(102, 202), stat(101, -1), stat(101, 202, '?'), '101 (short) S 1 202', '101 no comm']) {
    assert.throws(() => parseLinuxProcessStat(bad, 101), /invalid \/proc\/101\/stat/);
  }
});

test('Linux group scan excludes only zombies, including live members after a zombie', async () => {
  proc(['self', '2', '101', '102', '103'], {
    '/proc/2/stat': stat(2, 0, 'I'), '/proc/101/stat': stat(101, 202, 'Z'), '/proc/102/stat': stat(102, 303), '/proc/103/stat': stat(103, 202, 'X'),
  });
  assert.equal(await linuxGroupAlive(202), true);
  fs.readFile.mock.mockImplementation(async name => name === '/proc/self/stat' ? stat(process.pid, 1) :
    name === '/proc/2/stat' ? stat(2, 0, 'I') : name === '/proc/102/stat' ? stat(102, 303) : stat(Number(name.split('/')[2]), 202, 'Z'));
  assert.equal(await linuxGroupAlive(202), false);
  await assert.rejects(linuxGroupAlive(0), /positive process group/);
});

test('Linux concurrent process exit is ignored, other stat/read errors fail closed', async () => {
  proc(['101', '102'], {
    '/proc/101/stat': Object.assign(new Error('gone'), { code: 'ENOENT' }),
    '/proc/102/stat': Object.assign(new Error('gone'), { code: 'ESRCH' }),
  });
  assert.equal(await linuxGroupAlive(202), false);
  for (const code of ['EACCES', 'EPERM', 'EIO']) {
    fs.readFile.mock.mockImplementation(async name => {
      if (name === '/proc/self/stat') return stat(process.pid, 1);
      throw Object.assign(new Error('unobservable'), { code });
    });
    await assert.rejects(linuxGroupAlive(202), error => error.code === code);
  }
  fs.readFile.mock.mockImplementation(async name => name === '/proc/self/stat' ? stat(process.pid, 1) : 'corrupt');
  await assert.rejects(linuxGroupAlive(202), /invalid/);
});

test('Missing proc, wrong PID namespace and directory observation errors fail closed', async () => {
  mock.method(fs, 'readFile', async () => { throw Object.assign(new Error('no proc'), { code: 'ENOENT' }); });
  await assert.rejects(linuxGroupAlive(202), error => error.code === 'ENOENT');
  fs.readFile.mock.mockImplementation(async () => stat(process.pid + 1, 1));
  await assert.rejects(linuxGroupAlive(202), /invalid/);
  fs.readFile.mock.mockImplementation(async () => stat(process.pid, 1));
  mock.method(fs, 'readdir', async () => { throw Object.assign(new Error('denied'), { code: 'EACCES' }); });
  await assert.rejects(linuxGroupAlive(202), error => error.code === 'EACCES');
});

test('Actual delayed background writer finishes before Bash returns', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pi-drain-'));
  try {
    const events = [];
    const operations = createDrainedBashOperations({ event: (name, data) => events.push({ name, ...data }) });
    const result = await operations.exec('(sleep .1; printf settled > proof) >/dev/null 2>&1 &', directory, { onData() {} });
    assert.equal(result.exitCode, 0); assert.equal(await fs.readFile(path.join(directory, 'proof'), 'utf8'), 'settled');
    // Command execution is bounded by the stdin handoff and the shell's exit.
    assert.deepEqual(events.map(row => row.name), ['bash.spawn', 'bash.command.sent', 'bash.drain.started', 'bash.drain.completed']);
  } finally { await fs.rm(directory, { recursive: true, force: true }); }
});

test('bash.spawn and the AgentSFS spawned frame mark one boundary: the spawn having returned', async () => {
  // Plan D16 deducts from this boundary on both paths. The channel publishes inside spawn, before
  // the process exists; the AgentSFS frame is a microtask from there. bash.spawn carries the pid
  // spawn returned, in the synchronous code right after it, so it comes first and no event-loop
  // turn lies between the two. The synchronous bash.spawn boundary is preserved here.
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pi-spawn-boundary-'));
  const marks = [];
  const onSpawn = ({ process: child }) => {
    marks.push(['published', child.pid]);
    queueMicrotask(() => marks.push(['microtask', child.pid]));
    setImmediate(() => marks.push(['next turn', child.pid]));
  };
  dc.subscribe('child_process', onSpawn);
  try {
    const operations = createDrainedBashOperations({ event: (name, data) => { if (name === 'bash.spawn') marks.push([name, data.pid]); } });
    await operations.exec('true', directory, { onData() {} });
    assert.deepEqual(marks.map(([name]) => name), ['published', 'bash.spawn', 'microtask', 'next turn']);
    const [published, spawn, microtask] = marks;
    assert.equal(published[1], undefined);
    assert.equal(Number.isInteger(spawn[1]) && spawn[1] > 0, true);
    assert.equal(microtask[1], spawn[1]);
  } finally { dc.unsubscribe('child_process', onSpawn); await fs.rm(directory, { recursive: true, force: true }); }
});

test('Linux Bash drain ignores unavailable ps; macOS preserves the ps boundary', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'pi-drain-no-ps-'));
  const previous = process.env.PATH;
  try {
    // An executable named ps deliberately fails if the old dependency is used.
    await fs.writeFile(path.join(directory, 'ps'), '#!/bin/sh\nexit 87\n', { mode: 0o755 });
    process.env.PATH = directory;
    const operations = createDrainedBashOperations({ event() {} });
    const execute = () => operations.exec('(/bin/sleep .1; printf settled > proof) >/dev/null 2>&1 &', directory, { onData() {} });
    if (process.platform === 'linux') {
      const result = await execute();
      assert.equal(result.exitCode, 0); assert.equal(await fs.readFile(path.join(directory, 'proof'), 'utf8'), 'settled');
    } else {
      await assert.rejects(execute(), error => error.code === 87 || error.errors?.some(cause => cause.code === 87));
    }
  } finally {
    if (previous === undefined) delete process.env.PATH; else process.env.PATH = previous;
    await fs.rm(directory, { recursive: true, force: true });
  }
});
