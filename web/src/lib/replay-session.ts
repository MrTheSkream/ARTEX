// Session state of the traffic Replay tab: several request drafts ("tabs") per
// recorded exchange, each with the history of what it sent and got back.
//
// A lighter take on the Repeater workspace of ARTEX v0.3.32 (as imported by
// FailSafe ARTEX, AGPL-3.0), built on this tree's replay endpoint so every send
// still goes through the recording proxy. It is kept in memory only: requests
// and responses carry cookies and tokens, so nothing is written to browser
// storage, and a reload starts over from the recorded request.
//
// Generic over the form and result types so it stays free of UI imports and
// can be unit tested on its own (scripts/replay.test.mjs).

export const MAX_TABS = 10;
export const MAX_HISTORY = 20;
// Responses kept in history are clipped; the live result is never clipped.
export const MAX_HISTORY_RAW_CHARS = 256 * 1024;
// Exchanges whose session is remembered while browsing the traffic list.
export const MAX_SESSIONS = 20;

export interface ReplayError {
  title: string;
  message: string;
}

export interface ReplayResultLike {
  raw: string;
}

export interface ReplayHistoryEntry<F, R> {
  id: number;
  at: number; // epoch ms
  form: F;
  result: R | null;
  error: ReplayError | null;
  // The stored response was clipped to MAX_HISTORY_RAW_CHARS.
  clipped: boolean;
}

export interface ReplayTab<F, R> {
  id: number;
  form: F;
  result: R | null;
  error: ReplayError | null;
  history: ReplayHistoryEntry<F, R>[];
}

export interface ReplaySession<F, R> {
  tabs: ReplayTab<F, R>[];
  activeId: number;
}

let nextId = 0;
const newId = () => ++nextId;

function tab<F, R>(form: F): ReplayTab<F, R> {
  return { id: newId(), form, result: null, error: null, history: [] };
}

export function newSession<F, R>(form: F): ReplaySession<F, R> {
  const first = tab<F, R>(form);
  return { tabs: [first], activeId: first.id };
}

export function activeTab<F, R>(s: ReplaySession<F, R>): ReplayTab<F, R> {
  return s.tabs.find((t) => t.id === s.activeId) ?? s.tabs[0];
}

function mapTab<F, R>(
  s: ReplaySession<F, R>,
  id: number,
  fn: (t: ReplayTab<F, R>) => ReplayTab<F, R>,
): ReplaySession<F, R> {
  return { ...s, tabs: s.tabs.map((t) => (t.id === id ? fn(t) : t)) };
}

// addTab opens a new tab holding a copy of the active tab's form, so a variant
// can be tried without losing the current one. No-op at MAX_TABS.
export function addTab<F, R>(s: ReplaySession<F, R>, copy: (form: F) => F): ReplaySession<F, R> {
  if (s.tabs.length >= MAX_TABS) return s;
  const next = tab<F, R>(copy(activeTab(s).form));
  return { tabs: [...s.tabs, next], activeId: next.id };
}

// closeTab removes a tab; the last tab cannot be closed. Closing the active tab
// activates its left neighbour (or the new first tab).
export function closeTab<F, R>(s: ReplaySession<F, R>, id: number): ReplaySession<F, R> {
  if (s.tabs.length <= 1) return s;
  const index = s.tabs.findIndex((t) => t.id === id);
  if (index < 0) return s;
  const tabs = s.tabs.filter((t) => t.id !== id);
  const activeId = s.activeId === id ? tabs[Math.max(0, index - 1)].id : s.activeId;
  return { tabs, activeId };
}

export function selectTab<F, R>(s: ReplaySession<F, R>, id: number): ReplaySession<F, R> {
  return s.tabs.some((t) => t.id === id) ? { ...s, activeId: id } : s;
}

export function updateForm<F, R>(s: ReplaySession<F, R>, id: number, fn: (form: F) => F): ReplaySession<F, R> {
  return mapTab(s, id, (t) => ({ ...t, form: fn(t.form) }));
}

// startSend clears the tab's last outcome while a request is in flight.
export function startSend<F, R>(s: ReplaySession<F, R>, id: number): ReplaySession<F, R> {
  return mapTab(s, id, (t) => ({ ...t, result: null, error: null }));
}

// finishSend shows the outcome in the tab and records it, newest first, with
// the form that was sent. History is capped at MAX_HISTORY entries.
export function finishSend<F, R extends ReplayResultLike>(
  s: ReplaySession<F, R>,
  id: number,
  sent: F,
  outcome: { result: R } | { error: ReplayError },
  now = Date.now(),
): ReplaySession<F, R> {
  const result = "result" in outcome ? outcome.result : null;
  const error = "error" in outcome ? outcome.error : null;
  const clipped = result !== null && result.raw.length > MAX_HISTORY_RAW_CHARS;
  const stored = result && clipped ? { ...result, raw: result.raw.slice(0, MAX_HISTORY_RAW_CHARS) } : result;
  const entry: ReplayHistoryEntry<F, R> = { id: newId(), at: now, form: sent, result: stored, error, clipped };
  return mapTab(s, id, (t) => ({
    ...t,
    result,
    error,
    history: [entry, ...t.history].slice(0, MAX_HISTORY),
  }));
}

// restoreEntry loads a history entry's form and outcome back into its tab.
export function restoreEntry<F, R>(s: ReplaySession<F, R>, id: number, entryId: number): ReplaySession<F, R> {
  return mapTab(s, id, (t) => {
    const entry = t.history.find((e) => e.id === entryId);
    return entry ? { ...t, form: entry.form, result: entry.result, error: entry.error } : t;
  });
}

export function clearHistory<F, R>(s: ReplaySession<F, R>, id: number): ReplaySession<F, R> {
  return mapTab(s, id, (t) => ({ ...t, history: [] }));
}

// SessionCache remembers the sessions of the last MAX_SESSIONS exchanges, in
// memory, so switching to another exchange and back keeps the drafts.
export class SessionCache<S> {
  private readonly items = new Map<string, S>();

  constructor(private readonly max = MAX_SESSIONS) {}

  get(key: string): S | undefined {
    const value = this.items.get(key);
    if (value !== undefined) {
      this.items.delete(key);
      this.items.set(key, value);
    }
    return value;
  }

  set(key: string, value: S): void {
    this.items.delete(key);
    this.items.set(key, value);
    while (this.items.size > this.max) {
      const oldest = this.items.keys().next().value as string;
      this.items.delete(oldest);
    }
  }

  delete(key: string): void {
    this.items.delete(key);
  }

  get size(): number {
    return this.items.size;
  }
}
