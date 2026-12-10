/** Public BashOperations hooks: attach before stdin command, then prove cgroup empty. */
import { readFile, open, link, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { rpc } from './external_rpc.mjs';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// A clean tool, or one whose escaped writers the owner killed and drained: that violation is
// recorded in the receipt and the save proceeds, as RegenFS does. Anything unproved refuses.
export function drainAccepted(receipt) {
  return !!receipt && receipt.drained === true && receipt.scope === 'cgroup' && (receipt.complete === true ||
    (receipt.background_violation === true && receipt.attached === true && receipt.attach_error == null));
}
export function createBoundary() {
  const config = JSON.parse(process.env.AGENTFS_EXTERNAL_FS_JSON ?? '{}');
  if (!config.socket || !config.token) throw new Error('External cgroup drain requires owned RPC config');
  const scopes = new Map();
  return {
    beforeStart: async pid => {
      const scope = await rpc(config, { op: 'bash-started' });
      scopes.set(pid, scope.key);
      const root = join('/external-fs', scope.scope_control_key);
      // The reader rejects the first malformed assertion. Publish only a
      // complete file; link() preserves the old exclusive/no-overwrite rule.
      const pending = join(root, `.pid.${pid}.pending`);
      let file, created = false;
      try {
        file = await open(pending, 'wx', 0o600);
        created = true;
        await file.writeFile(`${pid} ${scope.scope_control_token}\n`);
        await file.close();
        file = undefined;
        await link(pending, join(root, 'pid'));
      } finally {
        try { await file?.close(); }
        finally { if (created) await unlink(pending); }
      }
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        try { if ((await readFile(join(root, 'ready'), 'utf8')).trim() === scope.scope_control_token) return; }
        catch (error) { if (error.code !== 'ENOENT') throw error; }
        await sleep(10);
      }
      throw new Error('external native cgroup attachment deadline');
    },
    afterGroupDrain: async pid => {
      const key = scopes.get(pid);
      if (!key) throw new Error('external native bash lacks a scope');
      scopes.delete(pid);
      const { receipt } = await rpc(config, { op: 'bash-finished', key });
      if (!drainAccepted(receipt)) throw new Error('external native cgroup did not prove a drained completed tool: ' + JSON.stringify(receipt));
      return receipt;
    },
  };
}
