/** Source-owned progress representation. Final/tool/session/wire events stay exact.
 * Snapshot-only transient diagnostics are intentionally not inspected or archived.
 */
export const SDK_PROGRESS_CONTRACT = 'sdk-message-update-progress-v1';
const object = (value: unknown): value is Record<string, any> => !!value && typeof value === 'object' && !Array.isArray(value);
const keys = (value: Record<string, any>, names: string[]) => Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const messageKeys = new Set(['role','content','api','provider','model','responseModel','responseId','providerThinkingLevel','thinkingLevel','diagnostics','usage','stopReason','deferred','errorMessage','rawStopReason','endTurn','timestamp','durationMs']);
function snapshot(value: unknown) {
  // Constant-size envelope checks only. Never traverse cumulative content/usage.
  return object(value) && Object.keys(value).every(key => messageKeys.has(key)) && value.role === 'assistant'
    && Array.isArray(value.content) && typeof value.api === 'string' && typeof value.provider === 'string'
    && typeof value.model === 'string' && object(value.usage) && typeof value.stopReason === 'string'
    && typeof value.timestamp === 'number' && Number.isFinite(value.timestamp)
    && ['responseModel','responseId','providerThinkingLevel','thinkingLevel','errorMessage','rawStopReason'].every(key => value[key] === undefined || typeof value[key] === 'string')
    && ['endTurn'].every(key => value[key] === undefined || typeof value[key] === 'boolean')
    && (value.deferred === undefined || object(value.deferred))
    && (value.durationMs === undefined || typeof value.durationMs === 'number' && Number.isFinite(value.durationMs))
    && (value.diagnostics === undefined || Array.isArray(value.diagnostics));
}
function toolCall(value: unknown) {
  return object(value) && Object.keys(value).every(key => ['type','id','name','arguments','thoughtSignature','namespace'].includes(key))
    && value.type === 'toolCall' && typeof value.id === 'string' && typeof value.name === 'string' && object(value.arguments)
    && ['thoughtSignature','namespace'].every(key => value[key] === undefined || typeof value[key] === 'string');
}
export function projectSdkEvent(value: unknown): any {
  if (!object(value) || value.type !== 'message_update' || !keys(value, ['type','message','assistantMessageEvent'])) return value;
  const update = value.assistantMessageEvent;
  if (!object(update) || !Number.isSafeInteger(update.contentIndex) || update.contentIndex < 0 || !snapshot(value.message) || !snapshot(update.partial)) return value;
  const start = ['text_start','thinking_start','toolcall_start'].includes(update.type);
  const delta = ['text_delta','thinking_delta','toolcall_delta'].includes(update.type);
  const textEnd = ['text_end','thinking_end'].includes(update.type);
  const callEnd = update.type === 'toolcall_end';
  const names = ['type','contentIndex','partial', ...(delta ? ['delta'] : textEnd ? ['content'] : callEnd ? ['toolCall'] : [])];
  if (!(start || delta || textEnd || callEnd) || !keys(update, names) || delta && typeof update.delta !== 'string'
      || textEnd && typeof update.content !== 'string' || callEnd && !toolCall(update.toolCall)) return value;
  const {partial: _omitted, ...progress} = update;
  return {type:'message_update', projection:SDK_PROGRESS_CONTRACT, assistantMessageEvent:progress};
}

/** Diagnostic projection only. SDK dispatch and authoritative SessionManager
 * objects are never changed. Transient token events are rejected in O(1). */
export function projectWorkerEvent(name: string, data: any = {}, debug = false): any | null {
  if (debug) return data;
  if (name === 'provider.stream' || name === 'provider.payload') return null;
  const pick = (value: any, names: string[]) => Object.fromEntries(names.filter(key => value?.[key] !== undefined).map(key => [key, value[key]]));
  const message = (value: any) => pick(value, ['role','timestamp','usage','stopReason','api','provider','model','durationMs']);
  if (name === 'sdk' || name === 'extension.event') {
    const native = data.native;
    if (!native || ['message_update','tool_execution_update'].includes(native.type)) return null;
    return {native: {...pick(native, ['type','toolCallId','toolName','isError','turnIndex','turnId','reason','durationMs']),
      ...(native.message ? {message_metadata:message(native.message)} : {}),
      ...(native.result ? {result_metadata:{...pick(native.result,['isError']),structuredContent:pick(native.result.structuredContent,['exit_code'])}} : {})}};
  }
  if (name === 'session.entry') return {entry_metadata:pick(data.entry,['type','id','parentId','timestamp'])};
  if (name === 'worker.initialized') return {...pick(data,['incarnation','transport']),session:pick(data.session,['id','leafId','incarnation','path','protocolIntegrity'])};
  if (name === 'attempt.handoff') return {...pick(data,['stopped','settled','ledger','verificationStatus']),session:pick(data.session,['id','leafId','incarnation','path'])};
  if (name === 'goal.receipt') return {tool:data.tool,status:data.result?.details?.goal?.status,goalId:data.result?.details?.goal?.goalId};
  if (name === 'goal.continuation') return {ledger:data.ledger};
  if (name === 'provider.response') return {status:data.status};
  if (name === 'extension.error') return {errorType:data.error?.name ?? 'ExtensionError'};
  if (name === 'provider.error' || name === 'deadline.abort.failed') return {...pick(data,['requestId','identity','usage','ledger']),errorType:data.error?.name ?? 'Error'};
  if (name === 'provider.end') return pick(data,['requestId','identity','usage','reportedUsage','usageUnavailableReason','stopReason','ledger']);
  const blocked = new Set(['content','text','thinking','reasoning','delta','partial','context','contextEntries','contextMessages','llmMessages','messages','message','entries','entry','args','arguments','payload','request','response','body','prompt','objective','feedback','error','stderr','stdout','output','input']);
  const strings = new Set(['type','event','name','tool','toolName','role','status','state','phase','stage','api','provider','model','system','arm','reason','stopReason','outcome','contract','scope','source','path','artifact','clock','clockDomain','incarnation','failure','category','operation','op','boundary','runId','trialId','attemptId','toolCallId','requestId','call_id','id','parentId','leafId','nativeGoalId','monotonicNs','timestamp','projection','identifier','trigger','method','kind','backend','generation','sequence','policy','errorType']);
  const metadata = (value: any, key = ''): any => {
    if (value == null || typeof value === 'number' || typeof value === 'boolean') return value;
    if (blocked.has(key)) return undefined;
    if (typeof value === 'string') return strings.has(key) || /(?:[Ii]d|_id|_sha256|Ns|_ns|_path|_artifact|_contract|_scope|_status|_state|_reason)$/.test(key) ? value : undefined;
    if (Array.isArray(value)) return value.map(child => metadata(child,key)).filter(child => child !== undefined);
    if (typeof value === 'object') return Object.fromEntries(Object.keys(value).filter(key => !blocked.has(key)).map(key => [key,metadata(value[key],key)]).filter(([,child]) => child !== undefined));
    return undefined;
  };
  return metadata(data);
}
