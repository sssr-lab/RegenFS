/** Defer only Goal's automatic turn delivery while a historical restore is held. */
import { AsyncLocalStorage } from 'node:async_hooks';
import { readFileSync } from 'node:fs';
import type { ExtensionAPI } from '@earendil-works/pi-coding-agent';

type Scope = Readonly<Record<string, unknown>>;
export class GoalRestoreHold {
  private active = false;
  private epoch: number | null = null;
  private deferredCount = 0;
  private sessionVersion = 0;
  constructor(private identity: () => Record<string, unknown>, private scope: AsyncLocalStorage<Scope>,
              private authorityFile: () => string | undefined) {}

  enter() {
    if (!this.active) {
      this.active = true;
      this.epoch = Number(this.identity().controlEpoch ?? 0);
      this.deferredCount = 0;
    }
  }
  state() { return { active: this.active, epoch: this.epoch, deferredCount: this.deferredCount }; }
  private authorityMatches(scope: Scope) {
    const path = this.authorityFile();
    if (!path) return true;
    try {
      const authority = JSON.parse(readFileSync(path, 'utf8'));
      return authority && typeof authority === 'object' && !Array.isArray(authority)
        && Object.keys(authority).length === 1 && Number.isSafeInteger(authority.epoch) && authority.epoch >= 0
        && authority.epoch === scope.recoveryEpoch;
    } catch { return false; }
  }
  release() {
    const current = this.identity();
    if (!this.active || Number(current.controlEpoch ?? 0) <= this.epoch!)
      throw new Error('Restored prompt requires an active hold and newer controlEpoch');
    if (!this.authorityMatches(current)) throw new Error('Restored prompt authority is not current');
    this.active = false;
    this.deferredCount = 0; // Old intents are discarded, never replayed beside the explicit prompt.
  }
  private suppressDelivery(version: number) {
    const scope = this.scope.getStore();
    const current = this.identity();
    // A late handler/timer cannot borrow the mutable identity or a new session.
    // Do not re-hold a successfully released new prompt merely for an old timer.
    if (!scope || version !== this.sessionVersion || scope.controlEpoch !== Number(current.controlEpoch ?? 0)) {
      this.deferredCount++;
      return true;
    }
    if (!this.authorityMatches(scope)) this.enter();
    if (this.active) { this.deferredCount++; return true; }
    return false;
  }
  facade(pi: ExtensionAPI): ExtensionAPI {
    const version = ++this.sessionVersion;
    return { ...pi,
      on: ((name: any, handler: (...args: any[]) => any) => pi.on(name, (...args: any[]) => {
        const scope = this.scope.getStore() ?? Object.freeze({ ...this.identity(), controlEpoch: Number(this.identity().controlEpoch ?? 0) });
        return this.scope.run(scope, () => handler(...args));
      })) as ExtensionAPI['on'],
      sendMessage: (message, options) => {
        if (options?.triggerTurn && this.suppressDelivery(version)) return;
        pi.sendMessage(message, options);
      },
      sendUserMessage: (content, options) => {
        if (this.suppressDelivery(version)) return;
        pi.sendUserMessage(content, options);
      },
    };
  }
}
