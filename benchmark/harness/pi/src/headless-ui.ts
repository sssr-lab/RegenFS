/** Public RPC UI surface: observable notifications/status, no implicit interactive choices. */
import type { ExtensionUIContext } from '@earendil-works/pi-coding-agent';
export function createHeadlessUI(base: ExtensionUIContext, emit: (name: string, data: object) => void): ExtensionUIContext {
  const unsupported = (operation: string): never => {
    emit('ui.unsupported', { operation });
    throw new Error(`Interactive extension UI operation is unsupported in the headless worker: ${operation}; use an explicit control-plane target`);
  };
  return {
    ...base,
    select: async () => unsupported('select'), confirm: async () => unsupported('confirm'),
    input: async () => unsupported('input'), editor: async () => unsupported('editor'),
    custom: async () => unsupported('custom'),
    notify: (message, level) => emit('ui.notification', { message, level: level ?? 'info' }),
    setStatus: (key, text) => emit('ui.status', { key, text: text ?? null }),
    setWorkingMessage: message => emit('ui.working', { message: message ?? null }),
    setWorkingVisible: visible => emit('ui.working-visible', { visible }),
    setWorkingIndicator: options => emit('ui.working-indicator', { options: options ?? null }),
    setHiddenThinkingLabel: label => emit('ui.hidden-thinking-label', { label: label ?? null }),
    setWidget: (key, content) => {
      if (typeof content === 'function') return unsupported('widget component');
      emit('ui.widget', { key, content: content ?? null });
    },
    setTitle: title => emit('ui.title', { title }),
    setFooter: factory => { if (factory) unsupported('footer component'); },
    setHeader: factory => { if (factory) unsupported('header component'); },
    onTerminalInput: () => unsupported('terminal input'),
    pasteToEditor: () => unsupported('paste editor'), setEditorText: () => unsupported('set editor text'),
    addAutocompleteProvider: () => unsupported('autocomplete'),
    setEditorComponent: factory => { if (factory) unsupported('editor component'); },
  };
}
