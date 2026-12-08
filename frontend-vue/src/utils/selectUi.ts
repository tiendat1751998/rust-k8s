export interface SelectUiPreset {
  base: string;
  leading: string;
  trailing: string;
  value: string;
  placeholder: string;
  content: string;
}

const SELECT_TRIGGER_SHARED =
  'px-3 pe-3 py-0 justify-between gap-2 bg-[var(--bg-field)] hover:bg-[var(--bg-field)] disabled:bg-[var(--bg-field)] disabled:opacity-55 rounded-[var(--rounded-md)] text-[var(--text-primary)] ring-0 shadow-none transition-[border-color,box-shadow,background-color] duration-150 data-[state=open]:border-[var(--focus-ring)] data-[state=open]:shadow-[var(--focus-halo)] focus-visible:ring-0 focus-visible:outline-[length:var(--focus-ring-width)] focus-visible:outline-[var(--focus-ring)] focus-visible:outline-offset-[1px] focus-visible:border-[var(--focus-ring)] focus-visible:shadow-[var(--focus-halo)]';

const SELECT_LEADING_SHARED = 'static inset-y-auto start-auto shrink-0 p-0';
const SELECT_TRAILING_SHARED = 'static inset-y-auto end-auto ms-auto shrink-0 p-0';
const SELECT_TEXT_SHARED = 'min-w-0 text-left';

const SELECT_CONTENT_BASE =
  'bg-[var(--bg-elevated)] border border-[var(--color-border-strong)] rounded-[var(--rounded-md)] shadow-[var(--shadow-elevated)]';

export const FORM_SELECT_UI: SelectUiPreset = {
  base: `w-full h-9 min-h-9 border border-[var(--border-interactive)] hover:border-[var(--border-interactive-hover)] text-[length:var(--text-body-sm)] md:text-[length:var(--text-body-sm)] ${SELECT_TRIGGER_SHARED}`,
  leading: SELECT_LEADING_SHARED,
  trailing: SELECT_TRAILING_SHARED,
  value: SELECT_TEXT_SHARED,
  placeholder: SELECT_TEXT_SHARED,
  content: `z-[120] min-w-[180px] ${SELECT_CONTENT_BASE}`,
};

export const MODAL_SELECT_UI: SelectUiPreset = {
  base: `w-full h-9 min-h-9 border border-[var(--border-interactive)] hover:border-[var(--border-interactive-hover)] text-[length:var(--text-body-sm)] md:text-[length:var(--text-body-sm)] ${SELECT_TRIGGER_SHARED}`,
  leading: SELECT_LEADING_SHARED,
  trailing: SELECT_TRAILING_SHARED,
  value: SELECT_TEXT_SHARED,
  placeholder: SELECT_TEXT_SHARED,
  content: `z-[130] min-w-[200px] ${SELECT_CONTENT_BASE}`,
};

export const PAGE_SELECT_UI: SelectUiPreset = {
  base: `h-8 min-h-8 min-w-[140px] border border-[var(--color-border-subtle)] hover:border-[var(--border-interactive-hover)] text-[length:var(--text-caption)] md:text-[length:var(--text-caption)] ${SELECT_TRIGGER_SHARED}`,
  leading: SELECT_LEADING_SHARED,
  trailing: SELECT_TRAILING_SHARED,
  value: SELECT_TEXT_SHARED,
  placeholder: SELECT_TEXT_SHARED,
  content: `z-[60] min-w-[168px] ${SELECT_CONTENT_BASE}`,
};
