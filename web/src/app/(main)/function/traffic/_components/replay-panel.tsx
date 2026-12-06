"use client";

import * as React from "react";

import { HistoryIcon, Loader2Icon, PlusIcon, RotateCcwIcon, SendIcon, XIcon } from "lucide-react";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { parseRawRequest, splitReplayHeaders } from "@/lib/replay";
import {
  activeTab,
  addTab,
  clearHistory,
  closeTab,
  finishSend,
  newSession,
  type ReplayError,
  type ReplaySession,
  restoreEntry,
  SessionCache,
  selectTab,
  startSend,
  updateForm,
} from "@/lib/replay-session";
import { httpStatusTone } from "@/lib/status";
import type { TrafficExchange, TrafficReplayHeader, TrafficReplayResult } from "@/lib/types";
import { cn } from "@/lib/utils";

type HeaderRow = TrafficReplayHeader & { key: number };

type ReplayForm = {
  method: string;
  url: string;
  rows: HeaderRow[];
  body: string;
  applyRules: boolean;
  // Headers of the recorded request that the server would not send.
  dropped: string[];
  binary: boolean;
  bodyPreviewOnly: boolean;
};

let rowKey = 0;
const toRows = (headers: TrafficReplayHeader[]): HeaderRow[] => headers.map((h) => ({ ...h, key: ++rowKey }));
// A copy of a form with fresh row keys, for a new tab or a restored entry.
const copyForm = (f: ReplayForm): ReplayForm => ({
  ...f,
  rows: toRows(f.rows.map(({ name, value }) => ({ name, value }))),
});

type Session = ReplaySession<ReplayForm, TrafficReplayResult>;
// Drafts survive a look at another exchange; memory only (see replay-session.ts).
const sessions = new SessionCache<Session>();

function initialForm(exchange: TrafficExchange, raw: string): ReplayForm {
  const parsed = parseRawRequest(raw);
  const { sent, notSent } = splitReplayHeaders(parsed.headers);
  return {
    method: exchange.method.toUpperCase(),
    url: exchange.url,
    rows: toRows(sent),
    body: parsed.binary ? "" : parsed.body,
    applyRules: false,
    dropped: notSent.filter((n) => n.toLowerCase() !== "host"),
    binary: parsed.binary,
    bodyPreviewOnly: parsed.bodyPreviewOnly,
  };
}

const ERROR_TITLES: Record<number, string> = {
  400: t("Invalid request"),
  413: t("Request body too large"),
  502: t("Proxy or upstream error"),
  503: t("Traffic capture is disabled"),
  504: t("Timed out"),
};

// The server's message, under a title that says what the status means.
function describeError(e: unknown): ReplayError {
  const message = e instanceof Error ? e.message : String(e);
  if (!(e instanceof ApiError)) return { title: t("Replay failed"), message };
  return { title: ERROR_TITLES[e.status] ?? t("Replay failed ({status})", { status: e.status }), message };
}

// ReplayPanel edits the selected exchange's request and sends it again through
// the proxy. Host comes from the URL and hop-by-hop headers are not sent.
export function ReplayPanel({
  exchange,
  raw,
  methods,
  onRecorded,
}: {
  exchange: TrafficExchange;
  // The recorded request, with Host filled in.
  raw: string;
  methods: string[];
  // Called when the replayed exchange was recorded, so the list can refetch.
  onRecorded: () => void;
}) {
  // Keyed on the exchange id, not the object: a list refetch hands a new object
  // for the same exchange, which must not reset the drafts or drop a send.
  const exchangeRef = React.useRef(exchange);
  exchangeRef.current = exchange;
  const exchangeId = exchange.id;
  const load = React.useCallback(
    (): { key: string; session: Session } => ({
      key: exchangeId,
      session:
        sessions.get(exchangeId) ?? newSession<ReplayForm, TrafficReplayResult>(initialForm(exchangeRef.current, raw)),
    }),
    [exchangeId, raw],
  );
  const [state, setState] = React.useState(load);
  const [sendingTab, setSendingTab] = React.useState<number | null>(null);
  // Answers for an older exchange are dropped.
  const generation = React.useRef(0);
  const methodListId = React.useId();
  const applyRulesId = React.useId();

  // Another exchange: its own drafts. The same exchange (a refetch, or its
  // detail loading again) keeps the current drafts and any send in flight.
  const loadedKey = React.useRef(state.key);
  React.useEffect(() => {
    if (loadedKey.current === exchangeId) return;
    loadedKey.current = exchangeId;
    generation.current++;
    setState(load());
    setSendingTab(null);
  }, [exchangeId, load]);
  React.useEffect(() => sessions.set(state.key, state.session), [state]);

  const session = state.session;
  const tab = activeTab(session);
  const { form, result, error } = tab;
  const sending = sendingTab !== null;
  const change = (fn: (s: Session) => Session) => setState((st) => ({ ...st, session: fn(st.session) }));

  const update = (patch: Partial<ReplayForm>) => change((s) => updateForm(s, tab.id, (f) => ({ ...f, ...patch })));
  const updateRow = (key: number, patch: Partial<TrafficReplayHeader>) =>
    change((s) =>
      updateForm(s, tab.id, (f) => ({ ...f, rows: f.rows.map((r) => (r.key === key ? { ...r, ...patch } : r)) })),
    );

  // Rows the user typed that the server would not send either.
  const ignored = new Set(splitReplayHeaders(form.rows).notSent.map((n) => n.toLowerCase()));

  const send = () => {
    const gen = ++generation.current;
    const tabId = tab.id;
    const sent = copyForm(form);
    setSendingTab(tabId);
    change((s) => startSend(s, tabId));
    api
      .trafficReplay({
        method: form.method.trim(),
        url: form.url.trim(),
        headers: splitReplayHeaders(form.rows).sent,
        body: form.body,
        body_base64: false,
        apply_rules: form.applyRules,
      })
      .then((r) => {
        if (gen !== generation.current) return;
        change((s) => finishSend(s, tabId, sent, { result: r }));
        if (r.recorded) onRecorded();
      })
      .catch((e: unknown) => {
        if (gen === generation.current) change((s) => finishSend(s, tabId, sent, { error: describeError(e) }));
      })
      .finally(() => {
        if (gen === generation.current) setSendingTab(null);
      });
  };

  const canSend =
    !sending && !form.binary && !form.bodyPreviewOnly && form.method.trim() !== "" && form.url.trim() !== "";
  // Repeated headers (Set-Cookie) share a name, so each keeps its original position as key.
  const sortedHeaders = (result?.headers ?? [])
    .map((h, position) => ({ ...h, position }))
    .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));

  return (
    <div className="space-y-4 p-5">
      <div className="flex flex-wrap items-center gap-1">
        {session.tabs.map((item, index) => (
          <div
            key={item.id}
            className={cn(
              "flex items-center rounded-md border text-xs",
              item.id === tab.id ? "border-primary bg-primary/10" : "border-transparent",
            )}
          >
            <button
              type="button"
              className="px-2 py-1 font-mono"
              aria-pressed={item.id === tab.id}
              disabled={sending}
              onClick={() => change((s) => selectTab(s, item.id))}
            >
              {t("Tab {n}", { n: index + 1 })}
              {sendingTab === item.id && <Loader2Icon className="ml-1 inline size-3 animate-spin" />}
            </button>
            {session.tabs.length > 1 && (
              <button
                type="button"
                className="pr-1.5 text-muted-foreground hover:text-foreground"
                aria-label={t("Close tab")}
                disabled={sending}
                onClick={() => change((s) => closeTab(s, item.id))}
              >
                <XIcon className="size-3" />
              </button>
            )}
          </div>
        ))}
        <Button
          size="icon"
          variant="ghost"
          className="size-7"
          aria-label={t("New tab")}
          title={t("New tab")}
          disabled={sending}
          onClick={() => change((s) => addTab(s, copyForm))}
        >
          <PlusIcon />
        </Button>
        <Button
          size="sm"
          variant="ghost"
          className="ml-auto text-xs"
          disabled={sending}
          onClick={() => update(initialForm(exchange, raw))}
        >
          <RotateCcwIcon />
          {t("Reset to the recorded request")}
        </Button>
      </div>

      <div className="flex gap-2">
        <Input
          aria-label={t("Method")}
          lang="en"
          className="w-32 font-mono uppercase"
          list={methodListId}
          value={form.method}
          onChange={(e) => update({ method: e.target.value.toUpperCase() })}
        />
        <datalist id={methodListId}>
          {methods.map((m) => (
            <option key={m} value={m} />
          ))}
        </datalist>
        <Input
          aria-label="URL"
          className="flex-1 font-mono"
          value={form.url}
          onChange={(e) => update({ url: e.target.value })}
        />
      </div>

      <div className="space-y-2">
        <div className="flex items-center justify-between">
          <span className="font-medium text-sm">{t("Headers")}</span>
          <Button
            size="sm"
            variant="outline"
            onClick={() => update({ rows: [...form.rows, ...toRows([{ name: "", value: "" }])] })}
          >
            <PlusIcon />
            {t("Add header")}
          </Button>
        </div>
        <p className="text-muted-foreground text-xs">{t("Host is taken from the URL.")}</p>
        {form.dropped.length > 0 && (
          <p className="text-muted-foreground text-xs">
            {t("Not sent (hop-by-hop or recomputed by the server): {headers}", { headers: form.dropped.join(", ") })}
          </p>
        )}
        {form.rows.map((row) => (
          <div key={row.key} className="flex items-center gap-2">
            <Input
              aria-label={t("Header name")}
              className={cn("w-48 font-mono text-xs", ignored.has(row.name.trim().toLowerCase()) && "line-through")}
              placeholder={t("Name")}
              value={row.name}
              onChange={(e) => updateRow(row.key, { name: e.target.value })}
            />
            <Input
              aria-label={t("Header value")}
              className="flex-1 font-mono text-xs"
              placeholder={t("Value")}
              value={row.value}
              onChange={(e) => updateRow(row.key, { value: e.target.value })}
            />
            <Button
              size="icon"
              variant="ghost"
              aria-label={t("Remove header")}
              onClick={() => update({ rows: form.rows.filter((r) => r.key !== row.key) })}
            >
              <XIcon />
            </Button>
          </div>
        ))}
        {ignored.size > 0 && (
          <p className="text-muted-foreground text-xs">{t("Struck-through headers are not sent by the server.")}</p>
        )}
      </div>

      <div className="space-y-2">
        <span className="font-medium text-sm">{t("Body")}</span>
        {form.binary ? (
          <p className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-amber-700 text-xs dark:text-amber-400">
            {t("The recorded body is binary (it contains NUL bytes). Replaying a binary body is not supported.")}
          </p>
        ) : (
          <>
            <Textarea
              aria-label={t("Body")}
              className="font-mono text-xs"
              value={form.body}
              onChange={(e) => update({ body: e.target.value })}
            />
            {form.bodyPreviewOnly && (
              <p className="text-amber-700 text-xs dark:text-amber-400">
                {t(
                  "The recorded body was too large to keep inline; only its preview is loaded, so replay is disabled for this exchange.",
                )}
              </p>
            )}
          </>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-4">
        <Button onClick={send} disabled={!canSend}>
          {sending ? <Loader2Icon className="animate-spin" /> : <SendIcon />}
          {t("Send")}
        </Button>
        <label htmlFor={applyRulesId} className="flex cursor-pointer items-center gap-2 text-xs select-none">
          <Checkbox
            id={applyRulesId}
            checked={form.applyRules}
            onCheckedChange={(checked) => update({ applyRules: checked === true })}
          />
          <span>{t("Apply capture rewrite rules")}</span>
        </label>
      </div>

      {error && (
        <div className="space-y-1 rounded-md border border-red-500/40 bg-red-500/10 p-3 text-xs">
          <div className="font-medium text-red-600 dark:text-red-400">{error.title}</div>
          <div className="break-all">{error.message}</div>
        </div>
      )}

      {result && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant="secondary" className={cn("font-mono tabular-nums", httpStatusTone(result.status))}>
              {result.status}
            </Badge>
            <span className="text-muted-foreground tabular-nums">{result.duration_ms} ms</span>
            {result.truncated && <Badge variant="outline">{t("truncated")}</Badge>}
          </div>
          {!result.recorded && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-amber-700 text-xs dark:text-amber-400">
              {t("Passthrough host: the response is shown here but was not recorded.")}
            </div>
          )}
          {sortedHeaders.length > 0 && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Header")}</TableHead>
                  <TableHead>{t("Value")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sortedHeaders.map((h) => (
                  <TableRow key={h.position}>
                    <TableCell className="align-top font-mono text-xs">{h.name}</TableCell>
                    <TableCell className="whitespace-normal break-all font-mono text-xs">{h.value}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <div className="-mx-5">
            <HttpCodeBlock raw={result.raw} />
          </div>
        </div>
      )}

      {tab.history.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 font-medium text-sm">
              <HistoryIcon className="size-3.5" />
              {t("Send history")}
            </span>
            <Button size="sm" variant="ghost" disabled={sending} onClick={() => change((s) => clearHistory(s, tab.id))}>
              {t("Clear history")}
            </Button>
          </div>
          <p className="text-muted-foreground text-xs">
            {t("Kept in memory for this browser session only; lost on reload.")}
          </p>
          <ul className="divide-y rounded-md border text-xs">
            {tab.history.map((entry) => (
              <li key={entry.id}>
                <button
                  type="button"
                  className="flex w-full items-center gap-2 px-2 py-1.5 text-left hover:bg-muted/50"
                  disabled={sending}
                  onClick={() => change((s) => restoreEntry(s, tab.id, entry.id))}
                >
                  <span className="text-muted-foreground tabular-nums">{new Date(entry.at).toLocaleTimeString()}</span>
                  <span className="font-mono">{entry.form.method}</span>
                  <span className="min-w-0 flex-1 truncate font-mono">{entry.form.url}</span>
                  {entry.result ? (
                    <Badge
                      variant="secondary"
                      className={cn("font-mono tabular-nums", httpStatusTone(entry.result.status))}
                    >
                      {entry.result.status}
                    </Badge>
                  ) : (
                    <Badge variant="destructive">{t("Error")}</Badge>
                  )}
                  {entry.result && (
                    <span className="text-muted-foreground tabular-nums">{entry.result.duration_ms} ms</span>
                  )}
                  {entry.clipped && <Badge variant="outline">{t("truncated")}</Badge>}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
