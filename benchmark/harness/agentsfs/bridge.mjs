/** Thin bridge to the existing resident controller. No ADD/PIN/evidence policy lives here. */
import { createConnection } from 'node:net';
import { randomUUID } from 'node:crypto';
import { join, isAbsolute } from 'node:path';
const MAX_MESSAGE = 1024 * 1024;
const TOOL_NAMES = { bash: 'exec', read: 'read', write: 'write', edit: 'edit' };
export function controllerRPC(socketPath, payload, timeoutMs = 660000) {
    const encoded = JSON.stringify(payload) + '\n';
    if (Buffer.byteLength(encoded) > MAX_MESSAGE)
        return Promise.reject(new Error('Controller request exceeds wire limit'));
    return new Promise((resolve, reject) => {
        const socket = createConnection(socketPath);
        let data = Buffer.alloc(0);
        let settled = false;
        const fail = error => {
            if (settled) return;
            settled = true;
            socket.destroy();
            reject(error);
        };
        socket.setTimeout(timeoutMs, () => fail(new Error('Resident controller RPC deadline')));
        socket.on('error', fail);
        socket.on('connect', () => socket.write(encoded));
        socket.on('data', chunk => {
            data = Buffer.concat([data, chunk]);
            if (data.length > MAX_MESSAGE)
                return fail(new Error('Controller response exceeds wire limit'));
            const end = data.indexOf(10);
            if (end < 0 || settled)
                return;
            try {
                const value = JSON.parse(data.subarray(0, end).toString('utf8'));
                if (value.ok !== true || value.run_id !== payload.run_id)
                    throw new Error(value.error ?? 'Controller response identity mismatch');
                settled = true;
                socket.end();
                resolve(value);
            }
            catch (error) {
                fail(error);
            }
        });
        socket.on('close', () => {
            if (!settled) fail(new Error('Controller closed before receipt'));
        });
    });
}
export function toolMetadata(args = {}) {
    const result = {};
    for (const key of ['command', 'cmd', 'cwd', 'workdir', 'path'])
        if (typeof args[key] === 'string')
            result[key] = args[key];
    return result;
}
export function nativeOutcome(name, result, failed = false) {
    if (failed)
        return { success: false, exit_code: null };
    if (name !== 'bash')
        return { success: result?.isError !== true, exit_code: null };
    const exit = result?.structuredContent?.exit_code;
    return { success: exit === 0 && result?.isError !== true, exit_code: Number.isInteger(exit) ? exit : null };
}
export class ResidentBridge {
    constructor(config, { emit = (_name, _data) => { }, rpc = controllerRPC } = {}) {
        this.config = { ...config };
        this.emit = (name, data) => emit(name, { clockDomain: `agentsfs-bridge-hrtime:${this.incarnation}`, monotonicNs: process.hrtime.bigint().toString(), ...data });
        this.rpc = rpc;
        this.owner = null;
        this.registration = null;
        this.active = null;
        this.failure = null;
        this.tail = Promise.resolve();
        this.incarnation = randomUUID();
        if (!['persistent', 'observe', 'base', 'opt'].includes(config.arm))
            throw new Error('Unknown RegenFS arm');
        for (const key of ['socket', 'workspaceRoot', 'containerWorkspace', 'scopeControlRoot'])
            if (!isAbsolute(config[key] ?? ''))
                throw new Error(`${key} must be explicit absolute path`);
        for (const key of ['runId', 'sandboxContainer', 'nativeExecutionKey'])
            if (typeof config[key] !== 'string' || !config[key])
                throw new Error(`Missing ${key}`);
    }
    assertHealthy() {
        if (this.failure) throw this.failure;
    }
    fail(error) {
        this.failure = error instanceof Error ? error : new Error(String(error));
        this.emit('agentsfs.bridge.fenced', { error: this.failure.message });
    }
    // Before a native restore stops its owner: no further request through this
    // incarnation, without the fence of a failed run. A new one replaces it.
    retire(reason) {
        if (this.active)
            throw new Error('RegenFS bridge has an active workspace lease');
        this.failure = new Error(reason);
        this.emit('agentsfs.bridge.retired', { reason, ownerId: this.owner });
    }
    async request(op, fields = {}) {
        this.assertHealthy();
        const start = process.hrtime.bigint();
        const receipt = await this.rpc(this.config.socket, { v: 1, run_id: this.config.runId, op, ...(this.owner ? { owner_id: this.owner } : {}), ...fields }, this.config.timeoutMs ?? 660000);
        if (typeof receipt.owner_id !== 'string' || !receipt.owner_id)
            throw new Error('Missing native controller owner identity');
        if (this.owner !== null && receipt.owner_id !== this.owner)
            throw new Error('Native controller owner changed; recovery/re-registration required');
        this.owner = receipt.owner_id;
        this.emit('agentsfs.rpc.receipt', { op, callId: fields.call_id ?? null, startedMonotonicNs: start.toString(), completedMonotonicNs: process.hrtime.bigint().toString(), receipt });
        return receipt;
    }
    async register(sessionId, spawnerSessionId = null) {
        if (typeof sessionId !== 'string' || !sessionId)
            throw new Error('Missing authoritative Pi session identity');
        if (this.registration) {
            if (this.registration.sessionId !== sessionId)
                throw new Error('Session changed without a new RegenFS bridge incarnation');
            return this.registration.receipt;
        }
        const receipt = await this.request('register_incarnation', { session_id: this.config.nativeExecutionKey, spawner_session_id: spawnerSessionId, container_name: this.config.sandboxContainer, workspace_root: this.config.workspaceRoot, container_workspace: this.config.containerWorkspace });
        this.registration = { sessionId, nativeSessionId: this.config.nativeExecutionKey, receipt };
        this.emit('agentsfs.incarnation.mapping', { logicalSessionId: sessionId, nativeSessionId: this.registration.nativeSessionId, bridgeIncarnation: this.incarnation, container: this.config.sandboxContainer, ownerId: this.owner });
        return receipt;
    }
    async beforeRequest(request = {}) {
        this.assertHealthy();
        if (!this.registration)
            throw new Error('Pi session incarnation is not registered');
        if (this.active)
            throw new Error('Model request attempted inside an active workspace lease');
        const started = process.hrtime.bigint();
        if (this.config.arm !== 'opt') {
            try {
                const receipt = await this.request('flush');
                this.emit('agentsfs.inference.gate.open', { ...request, schedule: 'base', startedMonotonicNs: started.toString(), completedMonotonicNs: process.hrtime.bigint().toString(), completedSequence: receipt.completed_sequence, ownerId: receipt.owner_id });
                return receipt;
            }
            catch (error) {
                this.fail(error);
                throw error;
            }
        }
        this.emit('agentsfs.inference.overlap.admitted', { ...request, schedule: 'opt', startedMonotonicNs: started.toString(), completedMonotonicNs: process.hrtime.bigint().toString(), ownerId: this.owner, scope: 'save acceptance only; overlap must be proved by native saver/request timeline' });
        return null;
    }
    scopeEnvironment() {
        const directive = this.active?.directive ?? {};
        if (!this.active || this.active.nativeTool !== 'exec')
            throw new Error('No active bash lease');
        const key = directive.scope_control_key, token = directive.scope_control_token;
        if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(key ?? '') || !/^[a-f0-9]{32,128}$/i.test(token ?? ''))
            throw new Error('Native per-tool scope directive missing or invalid');
        return { AGENTFS_SCOPE_CONTROL_DIR: join(this.config.scopeControlRoot, key), AGENTFS_SCOPE_CONTROL_TOKEN: token };
    }
    runTool({ toolName, toolCallId, args, signal }, invoke) {
        const nativeTool = TOOL_NAMES[toolName];
        if (!nativeTool)
            return invoke();
        // Serialization wraps both execution and the actual accepted tool_end receipt.
        const operation = this.tail.then(async () => {
            signal?.throwIfAborted();
            this.assertHealthy();
            if (!this.registration)
                throw new Error('Pi session incarnation is not registered');
            if (typeof toolCallId !== 'string' || !toolCallId)
                throw new Error('Missing original Pi tool call ID');
            const callId = `pi-${this.incarnation}-${toolCallId}`;
            if (callId.length > 200 || /[\/\x00-\x1f]/.test(callId))
                throw new Error('Unsafe or oversized native call ID');
            let start;
            try {
                start = await this.request('tool_start', { call_id: callId, tool_name: nativeTool, session_id: this.registration.nativeSessionId, sandbox_container: this.config.sandboxContainer, workspace_root: this.config.workspaceRoot, container_workspace: this.config.containerWorkspace, params: toolMetadata(args) });
            }
            catch (error) {
                this.fail(error);
                throw error;
            }
            this.active = { callId, toolCallId, nativeTool, directive: start.directive ?? {}, ownerId: start.owner_id };
            let result, executionError;
            const executeStarted = process.hrtime.bigint();
            try {
                signal?.throwIfAborted();
                result = await invoke();
            }
            catch (error) {
                executionError = error;
            }
            this.emit('agentsfs.tool.executed', { toolCallId, callId, toolName, startedMonotonicNs: executeStarted.toString(), completedMonotonicNs: process.hrtime.bigint().toString(), result, error: executionError ? String(executionError) : null });
            const outcome = nativeOutcome(toolName, result, !!executionError);
            try {
                const accepted = await this.request('tool_end', { call_id: callId, tool_name: nativeTool, session_id: this.registration.nativeSessionId, ...outcome, ...(signal?.aborted ? { abandon: true } : {}) });
                if (accepted.execution_scope?.complete === false)
                    throw new Error('Native execution scope rejected residual writers or failed attachment');
                this.emit('agentsfs.tool.accepted', { toolCallId, callId, toolName, nativeTool, outcome, accepted, scope: 'accepted async controller job; not a committed recovery point' });
            }
            catch (error) {
                this.fail(error);
                if (executionError)
                    throw new AggregateError([executionError, error], 'Tool execution and native end receipt failed');
                throw error;
            }
            finally {
                this.active = null;
            }
            if (executionError)
                throw executionError;
            return result;
        });
        this.tail = operation.catch(() => { });
        return operation;
    }
    async flush() { await this.tail; this.assertHealthy(); return this.request('flush'); }
}
