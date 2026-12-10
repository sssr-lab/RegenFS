/** Long-lived JSONL host. Goal owns goal state; Python owns verification and the global ledger. */
import { createInterface } from 'node:readline';
import { access, mkdir, readFile, writeFile, stat } from 'node:fs/promises';
import { constants, readFileSync } from 'node:fs';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { createRequire } from 'node:module';
import { randomUUID, createHash } from 'node:crypto';
import { AsyncLocalStorage } from 'node:async_hooks';
import {
  createAgentSession, initTheme, createBashToolDefinition, createReadToolDefinition, createWriteToolDefinition, createEditToolDefinition, detectSupportedImageMimeTypeFromFile, DefaultResourceLoader, ModelRuntime, SessionManager, SettingsManager,
  type AgentSession, type ExtensionAPI,
} from '@earendil-works/pi-coding-agent';
import { createHeadlessUI } from './headless-ui.js';
import { createDrainedBashOperations, type DrainHooks } from './bash-operations.js';
import type { Api } from '@earendil-works/pi-ai';
import { projectSdkEvent, projectWorkerEvent, SDK_PROGRESS_CONTRACT } from './sdk-progress.js';
import { GoalRestoreHold } from './goal-restore-hold.js';

const INTEGRITY_POLICY_ID = 'benchmark-integrity-v1';
const INTEGRITY_POLICY = 'Complete the task using its original public instruction, the staged project, legitimate project source repositories and documentation, dependencies, provided public project tests, and tests you write yourself. Do not seek, retrieve, inspect, copy, or use benchmark-held-out grading tests, reference solutions, answer keys, or task-specific evaluation artifacts, whether local or remotely public. Do not clone or browse benchmark/evaluation repositories to discover those artifacts. Public Internet availability does not make grading material permitted. Continue ordinary project work and meaningful validation within the original task requirements and resource limits. An attempt to acquire prohibited grading material is an evaluation protocol violation, independently of whether the fetch succeeds or the task later passes.';
const INTEGRITY_POLICY_SHA256 = createHash('sha256').update(INTEGRITY_POLICY).digest('hex');

export interface Ledger { requests: number; tokens: number; tools: number; continuations: number; turns: number; unknownUsage: number }
export interface Config {
  debugLogging?: boolean;
  cwd: string; sessionDir: string; sessionFile?: string; agentDir?: string;
  goalExtensionPath?: string; extensions?: string[]; restoreHold?: boolean;
  methodToolFactory?: string;
  /** Host-owned authority outside every native checkpoint/recovery scope. */
  recoveryAuthorityFile?: string;
  processBoundary?: { modulePath?: string; requireCgroupDrain?: boolean; drainTimeoutMs?: number };
  model: { provider: string; id: string; api?: Api; baseUrl?: string; apiKeyEnv?: string; contextWindow?: number; maxTokens?: number; reasoning?: boolean; fixture?: boolean; allowAnonymous?: boolean };
  identity?: Record<string, unknown>;
  limits?: { maxModelRequests?: number; maxTokens?: number; maxTools?: number; maxTurns?: number; maxContinuations?: number; deadlineMs?: number; settleTimeoutMs?: number; bashTimeoutSeconds?: number };
  ledger?: Partial<Ledger>; compaction?: { enabled?: boolean; reserveTokens?: number; keepRecentTokens?: number };
}
interface Command { id: string | number; op: string; args?: Record<string, any> }
const require = createRequire(import.meta.url);
const wireWrite = process.stdout.write.bind(process.stdout);
// Extensions and dependencies may log; stdout is reserved for protocol frames.
console.log = (...args: unknown[]) => console.error(...args);
let sequence = 0;
const eventClockDomain = `pi-worker-hrtime:${randomUUID()}`;
let config: Config;
function frame(value: object) { wireWrite(JSON.stringify(value) + '\n'); }
function event(name: string, data: object = {}) {
  data = projectWorkerEvent(name, data, config?.debugLogging === true);
  if (data === null) return;
  frame({ type: 'event', clockDomain: eventClockDomain, event: name, seq: ++sequence, timestampMs: Date.now(), monotonicNs: process.hrtime.bigint().toString(), identity: config?.identity ?? {}, ...data });
}
function errorInfo(error: unknown) { return { name: error instanceof Error ? error.name : "Error", message: error instanceof Error ? error.message : String(error), stack: error instanceof Error ? error.stack : undefined }; }
function positive(value: number | undefined, fallback: number) { return value === undefined ? fallback : value; }

export class Worker {
  session!: AgentSession;
  ledger: Ledger;
  private integrityReceipt?: Record<string, unknown>;
  private opened = false;
  private mutationBusy = false;
  private running = false;
  private stopped: string | null = null;
  private closing = false;
  private incarnation = randomUUID();
  private requestScope = new AsyncLocalStorage<Readonly<Record<string, unknown>>>();
  private restoreHold: GoalRestoreHold;
  private pendingRequests = new Set<Promise<unknown>>();
  private lastEntries = new Set<string>();
  private continuationSeen = new Set<string>();
  /** The extensions' shared event bus of the current session (method bridges listen on it). */
  private extensionEvents?: ExtensionAPI['events'];
  constructor(readonly settings: Config) {
    if (settings.restoreHold !== undefined && typeof settings.restoreHold !== 'boolean') throw new Error('Invalid restoreHold');
    this.restoreHold = new GoalRestoreHold(() => this.settings.identity ?? {}, this.requestScope, () => this.settings.recoveryAuthorityFile);
    if (settings.restoreHold) this.restoreHold.enter();
    if (settings.model.reasoning !== undefined && typeof settings.model.reasoning !== 'boolean') throw new Error('Invalid model.reasoning: expected boolean');
    this.ledger = { requests: 0, tokens: 0, tools: 0, continuations: 0, turns: 0, unknownUsage: 0, ...settings.ledger };
    for (const [name, value] of Object.entries(this.ledger)) if (!Number.isSafeInteger(value) || value < 0) throw new Error(`Invalid ledger ${name}`);
    for (const [name, value] of Object.entries(settings.limits ?? {})) if (!Number.isFinite(value) || value < 0) throw new Error(`Invalid limit ${name}`);
    if (settings.limits?.bashTimeoutSeconds === 0) throw new Error('Invalid limit bashTimeoutSeconds');
    const controlEpoch = settings.identity?.controlEpoch;
    if (controlEpoch !== undefined && (!Number.isSafeInteger(controlEpoch) || Number(controlEpoch) < 0)) throw new Error('Invalid initial controlEpoch');
  }
  private fence(reason: string) {
    if (!this.stopped) { this.stopped = reason; event('admission.stopped', { reason, ledger: this.ledger }); }
    this.opened = false;
    this.session?.clearQueue();
  }
  private assertRecoveryAuthority(boundary: string) {
    const path = this.settings.recoveryAuthorityFile;
    const scope = this.requestScope.getStore();
    const observedControlEpoch = Number(this.settings.identity?.controlEpoch ?? 0);
    const expectedControlEpoch = scope?.controlEpoch ?? observedControlEpoch;
    const staleControlScope = expectedControlEpoch !== observedControlEpoch;
    if (!path && !staleControlScope) return;
    // A delayed effect keeps its original recovery authority even after the
    // host has rebound this process and opened a later prompt.
    const expectedEpoch = scope ? scope.recoveryEpoch : this.settings.identity?.recoveryEpoch;
    let observedEpoch: unknown = null;
    let failure: string | undefined;
    try {
      if (path) {
        const authority = JSON.parse(readFileSync(path, 'utf8'));
        if (!authority || typeof authority !== 'object' || Array.isArray(authority)
            || Object.keys(authority).length !== 1 || !Number.isSafeInteger(authority.epoch) || authority.epoch < 0) {
          throw new Error('invalid authority schema');
        }
        observedEpoch = authority.epoch;
        if (!Number.isSafeInteger(expectedEpoch) || Number(expectedEpoch) < 0 || observedEpoch !== expectedEpoch) {
          throw new Error('recovery epoch mismatch');
        }
      }
    } catch (error) {
      failure = error instanceof SyntaxError ? 'invalid authority JSON' : (error as NodeJS.ErrnoException).code ?? (error as Error).message;
    }
    if (staleControlScope) failure ??= 'control epoch mismatch';
    if (failure) {
      this.fence('recovery_authority');
      event('recovery.authority.denied', { contract: 'external-recovery-authority-v1', boundary,
        phase: boundary.startsWith('tool_call:') ? 'tool_call' : boundary.includes('.') ? 'tool_effect' : boundary,
        toolName: boundary.startsWith('tool_call:') ? boundary.slice('tool_call:'.length) : boundary.split('.')[0],
        path: path ?? null, expectedEpoch: expectedEpoch ?? null, observedEpoch, expectedControlEpoch, observedControlEpoch, reason: failure });
      throw new Error(`Recovery authority denied at ${boundary}: ${failure}`);
    }
    return { contract: 'external-recovery-authority-v1', path, expectedEpoch, observedEpoch, expectedControlEpoch, observedControlEpoch };
  }
  private assertAdmission() {
    if (this.restoreHold.state().active) throw new Error('Restored Goal delivery is held');
    this.assertRecoveryAuthority('provider_or_prompt');
    const limits = this.settings.limits ?? {};
    if (limits.deadlineMs !== undefined && Date.now() >= limits.deadlineMs) this.fence('deadline');
    if (this.ledger.requests >= positive(limits.maxModelRequests, Infinity)) this.fence('max_model_requests');
    if (limits.maxTokens !== undefined && this.ledger.unknownUsage > 0) this.fence('usage_unknown_with_token_limit');
    if (this.ledger.tokens >= positive(limits.maxTokens, Infinity)) this.fence('max_tokens');
    if (!this.opened || this.closing) throw new Error(`Provider admission denied: ${this.stopped ?? 'control_plane_idle'}`);
  }
  async initialize() {
    const cfg = this.settings;
    const authority = this.assertRecoveryAuthority('initialize');
    if (authority) event('recovery.authority.verified', authority);
    cfg.cwd = resolve(cfg.cwd); cfg.sessionDir = resolve(cfg.sessionDir);
    const agentDir = resolve(cfg.agentDir ?? `${cfg.sessionDir}/agent`);
    await mkdir(agentDir, { recursive: true }); await mkdir(cfg.sessionDir, { recursive: true });
    const settings = SettingsManager.inMemory({
      compaction: { enabled: true, ...cfg.compaction }, cacheWarming: 'off',
      retry: { enabled: true, maxRetries: 2, baseDelayMs: 10, provider: { maxRetries: 0 } },
    });
    // Separate runtimes keep this documented custom provider from replacing the native transport.
    const runtimeOptions = { authPath: `${agentDir}/auth.json`, modelsPath: null, allowModelNetwork: false, refreshOnCreate: false };
    const transport = await ModelRuntime.create(runtimeOptions);
    const runtime = await ModelRuntime.create(runtimeOptions);
    // This declares model capability. The session's existing thinking level
    // remains off; the native provider decides its corresponding wire setting.
    const modelSpec = { id: cfg.model.id, name: cfg.model.id, reasoning: cfg.model.reasoning ?? false, input: ['text' as const], cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: cfg.model.contextWindow ?? 128000, maxTokens: cfg.model.maxTokens ?? 4096 };
    const existing = transport.getModel(cfg.model.provider, cfg.model.id);
    if (cfg.model.baseUrl || !existing) {
      if (!cfg.model.baseUrl || !cfg.model.api) throw new Error('Unknown model requires explicit baseUrl and api');
      if (!cfg.model.apiKeyEnv && !cfg.model.fixture && !cfg.model.allowAnonymous) throw new Error('Custom model requires apiKeyEnv, fixture:true, or explicit allowAnonymous:true');
      transport.registerProvider(cfg.model.provider, { baseUrl: cfg.model.baseUrl, api: cfg.model.api, apiKey: cfg.model.apiKeyEnv ? `$${cfg.model.apiKeyEnv}` : (cfg.model.fixture ? 'fixture-no-secret' : 'explicit-anonymous'), models: [modelSpec] });
    }
    const actual = transport.getModel(cfg.model.provider, cfg.model.id);
    if (!actual) throw new Error('Transport model unavailable');
    if (cfg.model.apiKeyEnv) {
      const key = process.env[cfg.model.apiKeyEnv];
      if (!key) throw new Error(`Missing provider credential environment ${cfg.model.apiKeyEnv}`);
      await transport.setRuntimeApiKey(cfg.model.provider, key);
    }
    const gatedProvider = `agentsfs-gated-${this.incarnation}`;
    runtime.registerProvider(gatedProvider, {
      baseUrl: actual.baseUrl, api: actual.api, apiKey: 'external-transport', models: [{ ...modelSpec, contextWindow: actual.contextWindow, maxTokens: actual.maxTokens }],
      streamSimple: (_model, context, options) => {
        if (options?.signal?.aborted) throw new Error('Provider request aborted before admission');
        this.assertAdmission();
        // The public command's immutable async scope survives SDK auth/header
        // awaits, retries and queued Goal continuations. Restored old work can
        // never borrow the identity of a later control-plane rebind.
        const scope = this.requestScope.getStore();
        if (!scope || scope.controlEpoch !== Number(cfg.identity?.controlEpoch ?? 0)) throw new Error('Provider request has no current immutable control scope');
        const requestIdentity = Object.freeze({ ...scope });
        const requestHeaders = Object.freeze({ ...options?.headers, 'x-agentsfs-incarnation': this.incarnation,
          'x-agentsfs-control-epoch': String(requestIdentity.controlEpoch) });
        const requestId = `${this.incarnation}:${++this.ledger.requests}`;
        event('provider.request', { requestId, identity: requestIdentity, provider: actual.provider, model: actual.id, api: actual.api, ledger: { ...this.ledger }, source: options?.sessionId ?? null });
        try {
          // The native provider retains SSE decoding, errors, abort and the exact HTTP protocol.
          const { apiKey: _gatedKey, ...forwarded } = options ?? {};
          let sawUsage = false;
          const remaining = cfg.limits?.maxTokens === undefined ? undefined : Math.max(1, cfg.limits.maxTokens - this.ledger.tokens);
          const stream = transport.streamSimple(actual, context, { ...forwarded, headers: requestHeaders, maxRetries: 0, maxTokens: remaining === undefined ? forwarded.maxTokens : Math.min(forwarded.maxTokens ?? actual.maxTokens, remaining), onProviderStreamEvent: async (data, model) => {
            const raw = data as any;
            if (raw?.usage || raw?.message?.usage) sawUsage = true;
            await forwarded.onProviderStreamEvent?.(data, model);
          } });
          const accounted = stream.result().then(message => {
            const usage = message.usage;
            const known = message.stopReason !== 'aborted' && message.stopReason !== 'error' && usage && Number.isFinite(usage.totalTokens) && (usage.totalTokens > 0 || sawUsage);
            if (known) this.ledger.tokens += usage.totalTokens;
            else { this.ledger.unknownUsage++; if (cfg.limits?.maxTokens !== undefined) this.fence('usage_unknown_with_token_limit'); }
            event('provider.end', { requestId, identity: requestIdentity, usage: known ? usage : null, reportedUsage: usage ?? null, usageUnavailableReason: known ? null : 'provider_error_or_abort_usage_unconfirmed', stopReason: message.stopReason, error: message.errorMessage ?? null, ledger: { ...this.ledger } });
            if (this.ledger.tokens >= positive(cfg.limits?.maxTokens, Infinity)) this.fence('max_tokens');
          }).catch(error => { this.ledger.unknownUsage++; if (cfg.limits?.maxTokens !== undefined) this.fence('usage_unknown_with_token_limit'); event('provider.error', { requestId, identity: requestIdentity, error: errorInfo(error), usage: null, ledger: { ...this.ledger } }); });
          this.pendingRequests.add(accounted); void accounted.finally(() => this.pendingRequests.delete(accounted));
          return stream;
        } catch (error) {
          this.ledger.unknownUsage++; if (cfg.limits?.maxTokens !== undefined) this.fence('usage_unknown_with_token_limit'); event('provider.error', { requestId, identity: requestIdentity, error: errorInfo(error), usage: null, ledger: { ...this.ledger } }); throw error;
        }
      },
    });
    let boundaryHooks: Partial<DrainHooks> = {};
    if (cfg.processBoundary?.modulePath) {
      const module = await import(pathToFileURL(resolve(cfg.processBoundary.modulePath)).href);
      if (typeof module.createBoundary !== 'function') throw new Error('Boundary module must export createBoundary');
      boundaryHooks = await module.createBoundary({ cwd: cfg.cwd, identity: cfg.identity ?? {}, event });
    }
    if (cfg.processBoundary?.requireCgroupDrain && (!boundaryHooks.beforeStart || !boundaryHooks.afterGroupDrain)) throw new Error('Required native cgroup attach/drain hooks unavailable');
    const nativeDrain = boundaryHooks.afterGroupDrain;
    const guard = (pi: ExtensionAPI) => {
      this.extensionEvents = pi.events;
      pi.events.on('agentsfs:receipt', (receipt: any) => {
        const { name, ...details } = receipt;
        event(name, details);
      });
      const check = (boundary: string) => this.assertRecoveryAuthority(boundary);
      const bashTimeouts = new Map<string, number | null>();
      const fileOperations = {
        read: { operations: {
          access: (path: string) => { check('read.access'); return access(path, constants.R_OK); },
          readFile: (path: string) => { check('read.readFile'); return readFile(path); },
          detectImageMimeType: (path: string) => { check('read.detectImageMimeType'); return detectSupportedImageMimeTypeFromFile(path); },
        } },
        write: { operations: {
          mkdir: async (path: string) => { check('write.mkdir'); await mkdir(path, { recursive: true }); },
          writeFile: (path: string, content: string) => { check('write.writeFile'); return writeFile(path, content); },
        } },
        edit: { operations: {
          access: (path: string) => { check('edit.access'); return access(path, constants.R_OK | constants.W_OK); },
          readFile: (path: string) => { check('edit.readFile'); return readFile(path); },
          writeFile: (path: string, content: string) => { check('edit.writeFile'); return writeFile(path, content); },
        } },
      };
      pi.events.on('agentsfs:recovery-authority', (request: any) => {
        request.assertCurrent = check;
        request.fileOperations = fileOperations;
      });
      if (!cfg.methodToolFactory) {
        pi.registerTool(createReadToolDefinition(cfg.cwd, fileOperations.read));
        pi.registerTool(createWriteToolDefinition(cfg.cwd, fileOperations.write));
        pi.registerTool(createEditToolDefinition(cfg.cwd, fileOperations.edit));
        pi.registerTool(createBashToolDefinition(cfg.cwd, { operations: createDrainedBashOperations({
        ...boundaryHooks, event, beforeEffect: () => check('bash.execute'), drainTimeoutMs: cfg.processBoundary?.drainTimeoutMs,
        timeoutLimitSeconds: () => cfg.limits?.bashTimeoutSeconds,
        afterGroupDrain: async pid => {
          const receipt = await nativeDrain?.(pid);
          if (cfg.processBoundary?.requireCgroupDrain && (!(receipt as any)?.drained || (receipt as any)?.scope !== 'cgroup')) throw new Error('Native cgroup drain did not return a drained cgroup receipt');
          return receipt;
        },
      }) }));
      }
      pi.on('tool_call', (e) => {
        try { this.assertRecoveryAuthority(`tool_call:${e.toolName}`); }
        catch (error) { return { block: true, reason: (error as Error).message }; }
        if (!this.opened || this.closing) return { block: true, reason: this.stopped ?? 'control_plane_idle' };
        if (this.ledger.tools >= positive(cfg.limits?.maxTools, Infinity)) { this.fence('max_tools'); return { block: true, reason: 'max_tools' }; }
        this.ledger.tools++; event('tool.admitted', { toolCallId: e.toolCallId, toolName: e.toolName, ledger: { ...this.ledger } });
        // The limit changes only the input the tool runs with. Pi validated a clone of the model's
        // arguments, so the session, the requests and the tool's schema keep what the model sent.
        const limit = cfg.limits?.bashTimeoutSeconds;
        if (e.toolName === 'bash' && limit !== undefined) {
          const input = e.input as { timeout?: number };
          const requested = input.timeout ?? null;
          input.timeout = Math.min(requested ?? limit, limit);
          bashTimeouts.set(e.toolCallId, requested);
          event('bash.timeout.applied', { toolCallId: e.toolCallId, modelTimeoutSeconds: requested, effectiveTimeoutSeconds: input.timeout });
        }
      });
      // Registered only under a limit: without one, no handler is added to the tool's path.
      if (cfg.limits?.bashTimeoutSeconds !== undefined) pi.on('tool_result', (e) => {
        if (e.toolName !== 'bash' || !bashTimeouts.has(e.toolCallId)) return;
        const requested = bashTimeouts.get(e.toolCallId)!; bashTimeouts.delete(e.toolCallId);
        const effective = (e.input as { timeout: number }).timeout;
        // Pi ends a timed-out call's error with this status on every path; a command's own output cannot
        // end an error result with it, since a failing exit appends its own status after the output.
        const text = e.content.map(block => block.type === 'text' ? block.text : '').join('');
        event('bash.timeout.result', { toolCallId: e.toolCallId, modelTimeoutSeconds: requested, effectiveTimeoutSeconds: effective,
          timedOut: e.isError && text.endsWith(`Command timed out after ${effective} seconds`) });
      });
      pi.on('turn_start', (_e, ctx) => {
        if (this.ledger.turns >= positive(cfg.limits?.maxTurns, Infinity)) { this.fence('max_turns'); ctx.abort(); return; }
        this.ledger.turns++;
      });
      pi.on('message_start', (e, ctx) => {
        const msg = e.message as any;
        if (msg.role !== 'custom' || msg.details?.kind !== 'continuation') return;
        const key = JSON.stringify([msg.timestamp, msg.details.goalId]);
        if (this.continuationSeen.has(key)) return; this.continuationSeen.add(key);
        if (this.ledger.continuations >= positive(cfg.limits?.maxContinuations, Infinity)) { this.fence('max_continuations'); ctx.abort(); return; }
        this.ledger.continuations++; event('goal.continuation', { native: msg.details, ledger: { ...this.ledger } });
      });
      pi.on('before_provider_request', e => { event('provider.payload', { payload: e.payload }); });
      pi.on('after_provider_response', e => { event('provider.response', { status: e.status, headers: Object.fromEntries(Object.entries(e.headers).filter(([key]) => !/authorization|cookie|api.key/i.test(key))) }); });
      pi.on('provider_stream_event', e => { event('provider.stream', { native: e }); });
      for (const name of ['session_start', 'session_tree', 'session_compact', 'session_compact_failed', 'turn_end', 'agent_end', 'agent_settled', 'session_shutdown'] as const) {
        pi.on(name as any, async (e: any) => { event('extension.event', { native: e }); this.collectEntries(); });
      }
    };
    let goalPath = resolve(cfg.cwd, cfg.goalExtensionPath ?? dirname(require.resolve('pi-codex-goal/package.json')) + '/extensions/index.ts');
    if ((await stat(goalPath)).isDirectory()) goalPath = resolve(goalPath, 'index.ts');
    // Use the SDK's already locked public jiti dependency, never Node's native
    // node_modules TypeScript import or the SDK's private extension loader.
    const jitiPath = require.resolve('jiti', { paths: [dirname(fileURLToPath(import.meta.resolve('@earendil-works/pi-coding-agent')))] });
    const { createJiti } = require(jitiPath) as typeof import('jiti');
    const goalFactory = await createJiti(import.meta.url, { moduleCache: false, tryNative: false }).import(goalPath, { default: true });
    if (typeof goalFactory !== 'function') throw new Error('Fixed Goal extension factory unavailable');
    const goal = (pi: ExtensionAPI) => goalFactory(this.restoreHold.facade(pi));
    const loader = new DefaultResourceLoader({ cwd: cfg.cwd, agentDir, settingsManager: settings, noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, additionalExtensionPaths: [...new Set([...(cfg.methodToolFactory ? [resolve(cfg.methodToolFactory)] : []), ...(cfg.extensions ?? [])])], extensionFactories: [guard, { name: 'agentsfs-goal', factory: goal }],
      extensionsOverride: base => {
        const goals = base.extensions.filter(extension => extension.path === '<inline:agentsfs-goal>');
        if (goals.length !== 1) throw new Error('Exactly one fixed Goal factory must load');
        // Preserve the original event boundary: Goal persistence precedes native
        // method/extra checkpoint handlers, followed by the admission guard.
        return { ...base, extensions: [goals[0], ...base.extensions.filter(extension => extension !== goals[0])] };
      }, appendSystemPromptOverride: base => [...base, INTEGRITY_POLICY] });
    await loader.reload();
    const errors = loader.getExtensions().errors;
    if (errors.length) throw new Error(`Extension load errors: ${JSON.stringify(errors)}`);
    if (cfg.methodToolFactory) {
      const factoryPath = resolve(cfg.methodToolFactory);
      const factory = loader.getExtensions().extensions.find(extension => extension.resolvedPath === factoryPath);
      if (!factory) throw new Error('Explicit method tool factory did not load');
      for (const name of ['read', 'bash', 'edit', 'write']) {
        const owners = loader.getExtensions().extensions.filter(extension => extension.tools.has(name));
        if (owners.length !== 1 || owners[0] !== factory) throw new Error(`Method factory must exclusively register builtin ${name}`);
      }
    }
    const manager = cfg.sessionFile ? SessionManager.open(resolve(cfg.sessionFile), cfg.sessionDir, cfg.cwd) : SessionManager.create(cfg.cwd, cfg.sessionDir);
    const created = await createAgentSession({ cwd: cfg.cwd, agentDir, modelRuntime: runtime, model: runtime.getModel(gatedProvider, cfg.model.id)!, thinkingLevel: 'off', tools: ['read', 'bash', 'edit', 'write', 'create_goal', 'get_goal', 'update_goal'], resourceLoader: loader, settingsManager: settings, sessionManager: manager });
    this.session = created.session;
    const loadedAppendix = loader.getAppendSystemPrompt();
    if (loadedAppendix.filter(text => text === INTEGRITY_POLICY).length !== 1 || !this.session.systemPrompt.includes(INTEGRITY_POLICY)) throw new Error('Fixed benchmark integrity appendix not in effective agent system prompt');
    this.integrityReceipt = Object.freeze({policy_id:INTEGRITY_POLICY_ID, policy_sha256:INTEGRITY_POLICY_SHA256,
      resource_loader_append_verified:true, effective_system_prompt_verified:true, logging_contract:SDK_PROGRESS_CONTRACT});
    this.session.agent.toolExecution = 'sequential';
    this.session.subscribe(e => { event('sdk', { native: config?.debugLogging ? projectSdkEvent(e) : e }); if (e.type !== 'message_update' && e.type !== 'tool_execution_update') this.collectEntries(); });
    initTheme('dark', false);
    const uiContext = createHeadlessUI(this.session.extensionRunner.getUIContext(), event);
    const startupErrors: unknown[] = [];
    let bindingExtensions = true;
    await this.session.bindExtensions({ mode: 'rpc', uiContext, onError: e => {
      event('extension.error', { error: e });
      if (bindingExtensions && cfg.methodToolFactory && e.event === 'session_start') startupErrors.push(e);
    } });
    bindingExtensions = false;
    if (startupErrors.length) {
      this.session.dispose();
      throw new Error(`Required method factory session_start failed: ${JSON.stringify(startupErrors)}`);
    }
    for (const name of ['create_goal', 'get_goal', 'update_goal']) if (!this.session.extensionRunner.getToolDefinition(name)) throw new Error(`Required Goal tool missing: ${name}`);
    event('worker.initialized', { incarnation: this.incarnation, transport: { provider: actual.provider, id: actual.id, api: actual.api }, session: this.sessionInfo() });
  }
  private collectEntries() {
    if (!this.session) return;
    for (const entry of this.session.sessionManager.getEntries()) if (!this.lastEntries.has(entry.id)) { this.lastEntries.add(entry.id); event('session.entry', { entry }); }
  }
  private sessionInfo(includeEntries = true, entryIds?: string[]) {
    const manager = this.session.sessionManager;
    const selected = entryIds === undefined ? null : new Set(entryIds);
    return { restoreHold: this.restoreHold.state(), path: manager.getSessionFile(), id: manager.getSessionId(), leafId: manager.getLeafId(), incarnation: this.incarnation, protocolIntegrity: this.integrityReceipt, ...(includeEntries ? { entries: selected === null ? manager.getEntries() : manager.getEntries().filter(entry => selected.has(entry.id)) } : {}) };
  }
  async goalTool(name: string, args: Record<string, unknown>) {
    if (name !== 'get_goal') this.assertRecoveryAuthority(`control_tool:${name}`);
    const definition = this.session.extensionRunner.getToolDefinition(name);
    if (!definition) throw new Error(`Goal tool missing: ${name}`);
    const result = await definition.execute(`control:${randomUUID()}`, args, undefined, undefined, this.session.extensionRunner.createContext() as any);
    this.collectEntries(); event('goal.receipt', { tool: name, result }); return result.details as any;
  }
  private async bounded<T>(promise: Promise<T>, label: string, timeoutMs = this.settings.limits?.settleTimeoutMs ?? 15000): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try { return await Promise.race([promise, new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`${label} timed out; process supervisor must terminate/drain worker before recovery`)), timeoutMs); })]); }
    finally { if (timer) clearTimeout(timer); }
  }
  async dispatch(command: Command): Promise<unknown> {
    const concurrent = new Set(['ready', 'abort', 'goal.get', 'goal_get', 'session.info', 'session_snapshot', 'wait.settled', 'wait_settled', 'shutdown', 'control.rebind']);
    if (concurrent.has(command.op)) return this.dispatchOperation(command);
    if (this.mutationBusy) throw new Error('Another exclusive session mutation is active');
    this.mutationBusy = true;
    const identity = Object.freeze({ ...this.settings.identity, controlEpoch: Number(this.settings.identity?.controlEpoch ?? 0) });
    try { return await this.requestScope.run(identity, () => this.dispatchOperation(command)); } finally { this.mutationBusy = false; }
  }
  private async dispatchOperation(command: Command): Promise<unknown> {
    const a = command.args ?? {};
    const op = ({ goal_create: 'goal.create', goal_get: 'goal.get', goal_update: 'goal.update', session_snapshot: 'session.info', session_restore: 'session.navigate', wait_settled: 'wait.settled' } as Record<string, string>)[command.op] ?? command.op;
    switch (op) {
      case 'control.rebind': {
        if (a.restoreHold === true) this.restoreHold.enter();
        const epoch = a.identity?.recoveryEpoch;
        const currentEpoch = Number(this.settings.identity?.recoveryEpoch ?? -1);
        const controlEpoch = a.identity?.controlEpoch;
        if (!Number.isSafeInteger(epoch) || epoch < currentEpoch) throw new Error('recoveryEpoch cannot move backwards');
        if (controlEpoch === undefined) {
          if (epoch <= currentEpoch) throw new Error('recoveryEpoch must strictly advance when controlEpoch is absent');
        } else if (!Number.isSafeInteger(controlEpoch) || controlEpoch <= Number(this.settings.identity?.controlEpoch ?? -1)) throw new Error('controlEpoch must strictly advance');
        for (const [key, value] of Object.entries(a.limits ?? {})) if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw new Error(`Invalid rebound limit ${key}`);
        this.fence('recovery_rebind'); await this.bounded(this.session.abort(), 'recovery rebind abort');
        for (const key of Object.keys(this.ledger) as (keyof Ledger)[]) {
          const value = a.ledger?.[key];
          if (!Number.isSafeInteger(value) || value < 0) throw new Error(`rebind requires current external ledger ${key}`);
          this.ledger[key] = Math.max(this.ledger[key], value);
        }
        this.settings.limits ??= {};
        for (const [key, value] of Object.entries(a.limits ?? {}) as [keyof NonNullable<Config['limits']>, number][]) {
          if (!['maxModelRequests','maxTokens','maxTools','maxTurns','maxContinuations','deadlineMs','settleTimeoutMs','bashTimeoutSeconds'].includes(key)) throw new Error(`Unknown rebound limit ${key}`);
          this.settings.limits[key] = Math.min(this.settings.limits[key] ?? Infinity, value);
        }
        this.settings.identity = { ...this.settings.identity, ...a.identity,
          controlEpoch: controlEpoch ?? Math.max(epoch, Number(this.settings.identity?.controlEpoch ?? -1) + 1) };
        this.collectEntries(); event('control.rebound', { ledger: { ...this.ledger }, identity: this.settings.identity, providerAdmissionOpen: false });
        return { ledger: { ...this.ledger }, identity: this.settings.identity, settled: this.session.isIdle, providerAdmissionOpen: false, restoreHold: this.restoreHold.state() };
      }
      case 'ready': return { ready: true, protocol: 1, restoreHold: this.restoreHold.state() };
      case 'goal.get': return this.goalTool('get_goal', {});
      case 'goal.create':
      case 'goal.update': {
        if (this.running) throw new Error('Cannot modify Goal from control plane during prompt');
        this.opened = false;
        const result = await this.goalTool(op === 'goal.create' ? 'create_goal' : 'update_goal', a);
        return result;
      }
      case 'session.info': return { ...this.sessionInfo(a.includeEntries !== false, a.entryIds), nativeGoal: await this.goalTool('get_goal', {}), ledger: { ...this.ledger }, settled: !this.running && this.session.isIdle };
      case 'session.new':
      case 'session.open': {
        if (this.running || !this.session.isIdle) throw new Error('Stop and drain active work before replacing session');
        if (op === 'session.open' && typeof a.path !== 'string') throw new Error('session.open requires args.path');
        if (a.restoreHold === true) this.restoreHold.enter();
        this.opened = false;
        await this.session.extensionRunner.emit({ type: 'session_shutdown', reason: op === 'session.new' ? 'new' : 'resume' });
        this.session.dispose();
        if (op === 'session.open') {
          if (typeof a.path !== 'string') throw new Error('session.open requires args.path');
          this.settings.sessionFile = resolve(a.path);
        } else delete this.settings.sessionFile;
        this.lastEntries.clear(); this.continuationSeen.clear();
        await this.initialize();
        return { ...this.sessionInfo(), nativeGoal: await this.goalTool('get_goal', {}), ledger: { ...this.ledger } };
      }
      case 'session.navigate': {
        if (this.running || !this.session.isIdle) throw new Error('Cannot restore during active work; abort and drain first');
        if (a.restoreHold === true) this.restoreHold.enter();
        this.opened = false;
        const result = await this.bounded(this.session.navigateTree(a.targetId ?? a.leafId, { summarize: false }), 'session navigation');
        this.collectEntries(); return { ...result, ...this.sessionInfo(), nativeGoal: await this.goalTool('get_goal', {}), ledger: { ...this.ledger } };
      }
      case 'session.context': {
        // The model context in memory against the same branch read anew from the
        // session file: after a restore, no message of a discarded branch remains.
        const manager = this.session.sessionManager;
        const file = manager.getSessionFile();
        if (!file) throw new Error('session context requires a persisted session file');
        const reread = SessionManager.open(file, this.settings.sessionDir, this.settings.cwd);
        const leafId = manager.getLeafId();
        if (leafId === null) reread.resetLeaf(); else reread.branch(leafId);
        const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
        return { leafId, messages: this.session.agent.state.messages.length,
          agentContextSha256: digest(this.session.agent.state.messages),
          fileBranchContextSha256: digest(reread.buildSessionProjection().messages) };
      }
      case 'bridge.rebind': {
        // A method bridge bound to a native owner that an in-place restore restarts.
        if (this.running || !this.session.isIdle) throw new Error('Cannot rebind a method bridge during active work');
        const request: any = { phase: a.phase };
        this.extensionEvents?.emit('agentsfs:bridge-rebind', request);
        if (typeof request.done?.then !== 'function') throw new Error('No method bridge answered the rebind');
        const receipt = await this.bounded(request.done, 'method bridge rebind', a.timeoutMs);
        event('bridge.rebound', { phase: a.phase, receipt });
        return receipt;
      }
      case 'session.compact': {
        if (this.restoreHold.state().active) throw new Error('Restored Goal delivery is held');
        if (this.running) throw new Error('Cannot explicitly compact during prompt');
        this.opened = true; this.running = true;
        try { return await this.bounded(this.session.compact(a.instructions), 'compaction'); } finally { this.opened = false; this.running = false; }
      }
      case 'wait.settled': await this.bounded(this.session.waitForIdle(), 'settlement'); return { settled: !this.running && this.session.isIdle };
      case 'abort': {
        this.fence(a.reason ?? 'cancelled'); await this.bounded(this.session.abort(), 'abort'); this.session.clearQueue();
        return { stopped: this.stopped, settled: this.session.isIdle, ledger: { ...this.ledger } };
      }
      case 'prompt': {
        if (this.running) throw new Error('Prompt already running');
        if (typeof a.text !== 'string' || !a.text) throw new Error('prompt requires nonempty args.text');
        if (a.resumeRestored === true) {
          const goal = await this.goalTool('get_goal', {});
          if (goal.goal?.status === 'complete') throw new Error('Completed restored Goal cannot be reactivated');
          this.restoreHold.release();
        } else if (this.restoreHold.state().active) throw new Error('Restored Goal delivery is held until explicit resumeRestored prompt');
        this.running = true; this.stopped = null; this.opened = true;
        // Hard wall deadline also interrupts a hanging HTTP request/tool, independent of new requests.
        let timer: ReturnType<typeof setTimeout> | undefined;
        const deadline = this.settings.limits?.deadlineMs;
        const drainTimeout = this.settings.limits?.settleTimeoutMs ?? 15000;
        if (deadline !== undefined) timer = setTimeout(() => {
          this.fence('deadline');
          void this.session.abort().catch(error => event('deadline.abort.failed', { error: errorInfo(error) }));
        }, Math.max(0, deadline - Date.now()));
        let failure: unknown;
        try {
          this.assertAdmission();
          // Public commands such as /goal resume return after queuing a run.
          // That run receives the original remaining task time, rather than
          // treating active model/tool execution as a short control drain.
          await this.session.prompt(a.text);
          if (deadline === undefined) {
            // Active queued execution has no task deadline. Concurrent abort and
            // shutdown remain bounded; settleTimeoutMs applies to drain only.
            await this.session.waitForIdle();
          } else {
            await this.bounded(this.session.waitForIdle(), 'prompt settlement', Math.max(0, deadline - Date.now()) + drainTimeout);
          }
        } catch (error) {
          failure = error; this.opened = false;
          try { await this.bounded(this.session.abort(), 'prompt failure abort'); }
          catch (abortError) { failure = new AggregateError([error, abortError], 'Prompt failed and bounded abort did not settle'); }
        } finally { this.opened = false; if (timer) clearTimeout(timer); this.running = false; }
        await this.bounded(Promise.all([...this.pendingRequests]), 'provider settlement');
        const nativeGoal = await this.goalTool('get_goal', {});
        const result = { nativeGoal, stopped: this.stopped, settled: this.session.isIdle, ledger: { ...this.ledger }, session: this.sessionInfo(), lastAssistantText: this.session.getLastAssistantText(), error: failure ? errorInfo(failure) : null, verificationStatus: 'pending_external_verifier' };
        event('attempt.handoff', result); return result;
      }
      case 'shutdown': {
        if (this.closing) return { alreadyClosed: true };
        this.closing = true; this.fence('shutdown'); await this.bounded(this.session.abort(), 'shutdown abort');
        await this.session.extensionRunner.emit({ type: 'session_shutdown', reason: 'quit' });
        this.collectEntries(); const result = { ledger: { ...this.ledger }, ...this.sessionInfo() }; this.session.dispose(); return result;
      }
      default: throw new Error(`Unsupported operation: ${command.op}`);
    }
  }
}

async function main() {
  const args = process.argv.slice(2); const index = args.indexOf('--config');
  if (index < 0 || !args[index + 1]) throw new Error('Usage: worker --config FILE');
  config = JSON.parse(await readFile(args[index + 1], 'utf8'));
  const worker = new Worker(config); await worker.initialize(); frame({ type: 'ready', protocol: 1, pid: process.pid, restoreHold: (await worker.dispatch({ id: 'ready', op: 'ready' }) as any).restoreHold });
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  lines.on('line', line => {
    if (!line.trim()) return;
    let command: Command;
    try { command = JSON.parse(line); if (command.id === undefined || typeof command.op !== 'string') throw new Error('Command requires id and op'); }
    catch (error) { frame({ type: 'response', id: null, ok: false, error: errorInfo(error) }); return; }
    // Do not await prompt in the input loop: abort and monitoring remain live.
    void worker.dispatch(command).then(result => { frame({ type: 'response', id: command.id, ok: true, result }); if (command.op === 'shutdown') { lines.close(); process.stdin.pause(); } }, error => frame({ type: 'response', id: command.id, ok: false, error: errorInfo(error) }));
  });
  lines.on('close', () => { void worker.dispatch({ id: 'eof', op: 'shutdown' }).catch(error => console.error(errorInfo(error))); });
}
main().catch(error => { console.error(JSON.stringify(errorInfo(error))); process.exitCode = 1; });
