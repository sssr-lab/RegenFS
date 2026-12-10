/** Public builtin BashOperations backend: retains Pi formatting, truncation and streaming. */
import { spawn, execFile } from 'node:child_process';
import { constants } from 'node:os';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import { getShellConfig, type BashOperations } from '@earendil-works/pi-coding-agent';
const exec = promisify(execFile);
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));
export interface DrainHooks {
  event: (name: string, data: object) => void;
  /** Runs before command bytes reach the shell; AgentSFS may attach its task cgroup here. */
  beforeEffect?: () => void;
  beforeStart?: (pid: number) => Promise<void>;
  /** May implement a stronger native cgroup drain and return its actual receipt. */
  afterGroupDrain?: (pid: number) => Promise<unknown>;
  drainTimeoutMs?: number;
  /** A row's limit on a call, in seconds. A call that reaches it ends in Pi's own timeout error, output
   * then status, as on the method tool path. A smaller timeout the model chose keeps this path's old error. */
  timeoutLimitSeconds?: () => number | undefined;
}
/** /proc stat's comm may contain spaces, newlines and closing parentheses. */
export function parseLinuxProcessStat(text: string, expectedPid: number): { state: string; group: number } {
  const open = text.indexOf('('), close = text.lastIndexOf(')');
  const pid = text.slice(0, open).trim();
  const fields = text.slice(close + 1).trim().split(/\s+/);
  if (open < 1 || close <= open || !/^[1-9][0-9]*$/.test(pid) || Number(pid) !== expectedPid ||
      !Number.isSafeInteger(expectedPid) || expectedPid <= 0 || fields.length < 20 ||
      !/^[RSDZTWtXxKPI]$/.test(fields[0] ?? '') || !/^[0-9]+$/.test(fields[1] ?? '') ||
      !/^[0-9]+$/.test(fields[2] ?? '') || !Number.isSafeInteger(Number(fields[2]))) {
    throw new Error(`Unobservable Linux process-group drain: invalid /proc/${expectedPid}/stat`);
  }
  return { state: fields[0]!, group: Number(fields[2]) };
}
/** Same PID namespace as the shell; unknown observations never prove drain. */
export async function linuxGroupAlive(group: number): Promise<boolean> {
  if (!Number.isSafeInteger(group) || group <= 0) throw new Error('Linux drain requires a positive process group');
  parseLinuxProcessStat(await fs.readFile('/proc/self/stat', 'utf8'), process.pid);
  for (const name of await fs.readdir('/proc')) {
    if (!/^[1-9][0-9]*$/.test(name)) continue;
    let text: string;
    try { text = await fs.readFile(`/proc/${name}/stat`, 'utf8'); }
    catch (error: any) {
      if (error.code === 'ENOENT' || error.code === 'ESRCH') continue;
      throw error;
    }
    const member = parseLinuxProcessStat(text, Number(name));
    if (member.group === group && member.state !== 'Z') return true;
  }
  return false;
}
async function groupAlive(pid: number): Promise<boolean> {
  try { process.kill(-pid, 0); } catch (error: any) { if (error.code === 'ESRCH') return false; throw error; }
  // Reparented zombies cannot write and cannot be killed; exclude them from the writer drain.
  if (process.platform === 'linux') return linuxGroupAlive(pid);
  const { stdout } = await exec('ps', ['-eo', 'pid=,pgid=,stat=']);
  return stdout.split('\n').some(line => { const fields = line.trim().split(/\s+/); return Number(fields[1]) === pid && !fields[2]?.startsWith('Z'); });
}
export function createDrainedBashOperations(hooks: DrainHooks): BashOperations {
  if (process.platform === 'win32') throw new Error('Pi benchmark process-group drain requires POSIX');
  return { exec: async (command, cwd, { onData, signal, timeout, env }) => {
    if (signal?.aborted) throw new Error('aborted');
    const shell = getShellConfig();
    // Pi's local backend uses -c; -s gives the controller a pre-execution attach boundary.
    const shellArgs = shell.args.filter(arg => arg !== '-c');
    hooks.beforeEffect?.();
    const child = spawn(shell.shell, [...shellArgs, '-s'], { cwd, env, detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
    child.stdout.on('data', onData); child.stderr.on('data', onData); child.stdin.on('error', () => {});
    const closed = new Promise<void>(yes => child.once('close', () => yes()));
    const completion = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((yes, no) => { child.once('error', no); child.once('exit', (code, sig) => yes({ code, signal: sig })); });
    let timer: ReturnType<typeof setTimeout> | undefined; let timedOut = false; let nativeDrainInvoked = false;
    const kill = () => { if (child.pid) try { process.kill(-child.pid, 'SIGKILL'); } catch (error: any) { if (error.code !== 'ESRCH') throw error; } };
    const abort = () => kill();
    const limitReached = () => timedOut && timeout === hooks.timeoutLimitSeconds?.();
    try {
      if (!child.pid) return await completion.then(x => ({ exitCode: x.code }));
      hooks.event('bash.spawn', { pid: child.pid, processGroup: child.pid, cwd, command });
      signal?.addEventListener('abort', abort, { once: true });
      if (signal?.aborted) { kill(); throw new Error('aborted'); }
      await hooks.beforeStart?.(child.pid);
      if (signal?.aborted) { kill(); throw new Error('aborted'); }
      if (timeout !== undefined) timer = setTimeout(() => { timedOut = true; kill(); }, timeout * 1000);
      hooks.beforeEffect?.();
      // The attached shell is waiting on stdin: command execution starts here.
      hooks.event('bash.command.sent', { pid: child.pid });
      child.stdin.end(command);
      const result = await completion;
      const start = Date.now(); let killedDescendants = false; hooks.event('bash.drain.started', { pid: child.pid });
      while (await groupAlive(child.pid)) {
        if (signal?.aborted || Date.now() - start >= (hooks.drainTimeoutMs ?? 5000)) { killedDescendants = true; kill(); break; }
        await sleep(20);
      }
      const killDeadline = Date.now() + 2000;
      while (await groupAlive(child.pid)) { if (Date.now() >= killDeadline) throw new Error('process group failed to drain'); await sleep(20); }
      nativeDrainInvoked = true;
      const nativeReceipt = await hooks.afterGroupDrain?.(child.pid);
      await Promise.race([closed, sleep(2000).then(() => { throw new Error('output handles did not drain; an escaped process may retain descriptors'); })]);
      hooks.event('bash.drain.completed', { pid: child.pid, durationMs: Date.now() - start, scope: 'POSIX process group; escaped process groups not covered', nativeReceipt: nativeReceipt ?? null });
      if (signal?.aborted) throw new Error('aborted');
      if (killedDescendants) throw new Error('background descendants exceeded drain deadline and were killed');
      if (timedOut) throw new Error(limitReached() ? `timeout:${timeout}` : `Command timed out after ${timeout} seconds`);
      return { exitCode: result.code ?? (result.signal ? 128 + (constants.signals[result.signal] ?? 1) : null) };
    } catch (error) {
      kill();
      let cleanupError: unknown;
      try {
        await completion.catch(() => {});
        if (child.pid) {
          const until = Date.now() + 2000;
          while (await groupAlive(child.pid)) { if (Date.now() >= until) throw new Error('failed shell group cleanup'); await sleep(20); }
          if (!nativeDrainInvoked) { nativeDrainInvoked = true; await hooks.afterGroupDrain?.(child.pid); }
        }
        await Promise.race([closed, sleep(2000).then(() => { throw new Error('failed shell output cleanup'); })]);
      } catch (failure) { cleanupError = failure; hooks.event('bash.drain.failed', { pid: child.pid ?? null, error: String(failure) }); }
      hooks.event('bash.execution.failed', { pid: child.pid ?? null, error: String(error), cleanupError: cleanupError ? String(cleanupError) : null });
      if (limitReached() && !signal?.aborted) throw new Error(`timeout:${timeout}`);
      if (cleanupError) throw new AggregateError([error, cleanupError], 'Shell execution failed and drain could not be confirmed');
      throw error;
    }
    finally { if (timer) clearTimeout(timer); signal?.removeEventListener('abort', abort); child.stdin.destroy(); }
  } };
}
