import { connect } from 'node:net';
export function rpc(config, body) {
  return new Promise((resolve, reject) => {
    // The driver's bound exceeds the method's own bound on the save (ExternalFS):
    // the driver answers, so a save it still awaits is not fenced here.
    if (!Number.isSafeInteger(config.timeoutMs) || config.timeoutMs <= 0) {
      reject(new Error('external native RPC requires the bound of its driver')); return;
    }
    const socket = connect(config.socket); let pending = '';
    socket.setTimeout(config.timeoutMs, () => socket.destroy(new Error('external native RPC timeout; outcome uncertain')));
    socket.on('connect', () => socket.write(JSON.stringify({ ...body, token: config.token }) + '\n'));
    socket.on('data', chunk => {
      pending += chunk.toString();
      if (pending.length > 1024 * 1024) socket.destroy(new Error('external native response too large'));
      else if (pending.includes('\n')) {
        try { const result = JSON.parse(pending.split('\n')[0]); if (!result.ok) reject(new Error(result.error)); else resolve(result); }
        catch (error) { reject(error); }
        socket.end();
      }
    });
    socket.on('error', reject);
    socket.on('end', () => { if (!pending.includes('\n')) reject(new Error('external native RPC incomplete')); });
  });
}
