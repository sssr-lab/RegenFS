/** Public awaited tool-result barrier; filesystem points are not Pi session commits. */
// @ts-ignore External source uses the public loader for its adjacent module.
import { rpc } from './external_rpc.mjs';
import type { ExtensionAPI } from '@earendil-works/pi-coding-agent';
export default function externalCheckpoint(pi: ExtensionAPI) {
  const config = JSON.parse(process.env.AGENTFS_EXTERNAL_FS_JSON ?? '{}');
  if (!config.socket || !config.token) throw new Error('External FS requires explicit owned native RPC config');
  let failed: string | undefined;
  const emit = (name: string, data: object) => pi.events.emit('agentsfs:receipt', { name, system: config.system, ...data });
  pi.on('tool_call', event => failed && ['read', 'bash', 'write', 'edit'].includes(event.toolName) ? { block: true, reason: failed } : undefined);
  pi.on('before_provider_request', (_event, ctx) => { if (failed) ctx.abort(); });
  pi.on('tool_result', async (event, ctx) => {
    if (!['bash', 'write', 'edit'].includes(event.toolName)) return;
    if (failed) { ctx.abort(); return { isError: true, content: [{ type: 'text', text: failed }] }; }
    try {
      const receipt = await rpc(config, { op: 'tool-completed', toolName: event.toolName, toolCallId: event.toolCallId });
      if (!receipt.ok || receipt.toolCallId !== event.toolCallId) throw new Error(receipt.error ?? 'external native tool identity mismatch');
      emit('external-native-tool-checkpoint', { toolCallId: event.toolCallId, toolName: event.toolName, receipt, sessionPairCommitted: false });
    } catch (error) {
      failed = 'External native save failed; run fenced: ' + String(error);
      emit('external-native-checkpoint-failed', { toolCallId: event.toolCallId, error: failed });
      ctx.abort();
      // Pi reports extension errors and continues; sticky tool admission above
      // and abort are required in addition to returning this public error.
      return { isError: true, content: [{ type: 'text', text: failed }] };
    }
  });
}
