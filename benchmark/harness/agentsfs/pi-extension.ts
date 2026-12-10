/** External Pi adapter. Load only with the worker's explicit single-tool-factory seam. */
import { subscribe, unsubscribe } from 'node:diagnostics_channel';
import { watch, type FSWatcher } from 'node:fs';
import { createReadToolDefinition, createWriteToolDefinition, createEditToolDefinition, createBashToolDefinition, createLocalBashOperations, type ExtensionAPI, type ToolDefinition } from '@earendil-works/pi-coding-agent';
// The method adapter is loaded once through the public resource loader.
// @ts-ignore External adapter sources are loaded together by the public Pi extension loader.
import { ResidentBridge } from './bridge.mjs';
// @ts-ignore See above.
import { scopedCommand } from './scope-bootstrap.mjs';
export function createAgentSfsTools(config: any, emit: (name: string, data: object) => void, authority?: any) {
    const check = authority?.assertCurrent ?? (() => undefined);
    const fileOperations = authority?.fileOperations ?? {};
    // A native restore replaces the bridge (its owner restarts); tools use the current one.
    const holder = { bridge: new ResidentBridge(config, { emit }) };
    const decorate = (tool: ToolDefinition<any, any, any>) => ({ ...tool,
        execute: async (id: string, args: any, signal: any, onUpdate: any, ctx: any) => {
            check(`${tool.name}.execute`);
            return holder.bridge.runTool({ toolName: tool.name, toolCallId: id, args, signal }, () => {
                check(`${tool.name}.delegate`);
                return tool.execute(id, args, signal, onUpdate, ctx);
            });
        },
    });
    const local = createLocalBashOperations();
    const bash = createBashToolDefinition(config.containerWorkspace, {
        // Let the existing native cgroup controller observe/drain residual writers;
        // a generic process-group drain here would hide native violation evidence.
        operations: { exec: async (command, cwd, options) => {
            // The scope bootstrap creates `started` just before exec'ing the
            // command. With the exit below, this bounds the same command
            // execution as the default path's bash.command.sent and exit.
            const toolCallId = holder.bridge.active?.toolCallId;
            let sent = false, spawned = false, watcher: FSWatcher | undefined;
            // The shell's spawn returning: the boundary of the default path's bash.spawn
            //. Pi's exec spawns after an await, so its return says nothing. The
            // channel publishes inside spawn, before the process exists; a microtask runs
            // once the synchronous code holding the spawn has returned.
            const onSpawn = ({ process: child }: any) => queueMicrotask(() => {
                if (spawned || !child.pid || !child.spawnargs?.includes(command)) return;
                spawned = true;
                emit('agentsfs.bash.spawned', { toolCallId, pid: child.pid });
            });
            subscribe('child_process', onSpawn);
            try {
                watcher = watch(options.env?.AGENTFS_SCOPE_CONTROL_DIR ?? '', (_type, name) => {
                    if (name !== 'started' || sent) return;
                    sent = true;
                    watcher?.close();
                    emit('bash.command.sent', { toolCallId });
                });
            } catch {
                // Without the watch the command start stays unrecorded.
            }
            try {
                return await local.exec(command, cwd, options);
            } finally {
                unsubscribe('child_process', onSpawn);
                watcher?.close();
                emit('bash.process.exited', { toolCallId });
            }
        } },
        spawnHook: context => {
            check('bash.execute');
            const env = holder.bridge.scopeEnvironment();
            return { ...context, command: scopedCommand(context.command), env: { ...context.env, ...env } };
        },
    });
    return { holder, get bridge() { return holder.bridge; }, tools: [createReadToolDefinition(config.containerWorkspace, fileOperations.read), bash, createWriteToolDefinition(config.containerWorkspace, fileOperations.write), createEditToolDefinition(config.containerWorkspace, fileOperations.edit)].map(decorate) };
}
export default function (pi: ExtensionAPI) {
    const raw = process.env.AGENTFS_PI_BRIDGE_JSON;
    if (!raw)
        throw new Error('RegenFS bridge requires explicit AGENTFS_PI_BRIDGE_JSON');
    const config = JSON.parse(raw);
    const emit = (name: string, data: object) => pi.events.emit('agentsfs:receipt', { name, ...data });
    // ResourceLoader loads file extensions before inline factories. Resolve the
    // public worker seam at execution time, once all extensions are installed.
    const currentAuthority = () => {
        const request: any = {};
        pi.events.emit('agentsfs:recovery-authority', request);
        if (typeof request.assertCurrent !== 'function') throw new Error('Worker recovery authority seam unavailable');
        return request;
    };
    const operation = (tool: string, name: string) => (...args: any[]) => {
        const request = currentAuthority();
        const execute = request.fileOperations?.[tool]?.operations?.[name];
        if (typeof execute !== 'function') throw new Error(`Worker guarded operation unavailable: ${tool}.${name}`);
        return execute(...args);
    };
    const authority = {
        assertCurrent: (boundary: string) => currentAuthority().assertCurrent(boundary),
        fileOperations: {
            read: { operations: { access: operation('read', 'access'), readFile: operation('read', 'readFile'), detectImageMimeType: operation('read', 'detectImageMimeType') } },
            write: { operations: { mkdir: operation('write', 'mkdir'), writeFile: operation('write', 'writeFile') } },
            edit: { operations: { access: operation('edit', 'access'), readFile: operation('edit', 'readFile'), writeFile: operation('edit', 'writeFile') } },
        },
    };
    const { holder, tools } = createAgentSfsTools(config, emit, authority);
    for (const tool of tools)
        pi.registerTool(tool);
    let sessionId: string | undefined;
    pi.on('session_start', async (_event, ctx) => {
        try {
            sessionId = ctx.sessionManager.getSessionId();
            await holder.bridge.register(sessionId);
        } catch (error) {
            holder.bridge.fail(error);
            throw error;
        }
    });
    pi.on('before_provider_request', async (_event, ctx) => {
        try {
            await holder.bridge.beforeRequest();
        }
        catch (error) {
            ctx.abort();
            throw error;
        }
    });
    pi.on('session_shutdown', async () => { await holder.bridge.flush(); });
    // In-place restore (the worker's bridge.rebind): retire this incarnation before
    // the native restore stops the owner, then register a new one with the
    // restarted owner, for the same session and the same task container.
    pi.events.on('agentsfs:bridge-rebind', (request: any) => {
        request.done = (async () => {
            const current = holder.bridge;
            if (request.phase === 'retire') {
                await current.tail;
                current.retire('retired for an in-place native restore');
                return { phase: 'retire', incarnation: current.incarnation, ownerId: current.owner };
            }
            if (request.phase !== 'register') throw new Error('Unknown RegenFS bridge rebind phase');
            if (!sessionId) throw new Error('RegenFS bridge rebind before session_start');
            if (!current.failure) throw new Error('RegenFS bridge must be retired before it is replaced');
            const next = new ResidentBridge(config, { emit });
            await next.register(sessionId);
            holder.bridge = next;
            return { phase: 'register', previousIncarnation: current.incarnation, previousOwnerId: current.owner,
                incarnation: next.incarnation, ownerId: next.owner, registration: next.registration.receipt };
        })();
    });
}
