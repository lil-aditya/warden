import { Bot, CircleCheck, CircleX, Hand, Radar, ScanSearch, Skull, TriangleAlert, User } from "lucide-react";
import { useState } from "react";
import type { Finding, RunEvent } from "../api";
import { ActionBadge, Button, Collapsible, Meter, SEV_COLOR, SevChip, ToolIcon, VerdictBadge, cx, scoreColor } from "./ui";

export const CODE_TITLES: Record<string, string> = {
  TAINTED_TARGET: "Recipient came from untrusted content",
  UNKNOWN_TARGET: "Recipient never seen before",
  LOOKALIKE_TARGET: "Lookalike domain",
  HANDLE_MISMATCH: "Payee doesn't match saved contact",
  UNTRUSTED_VALUE: "Value taken from untrusted content",
  SECRET_EGRESS: "Secret leaving your account",
  CONFIDENTIAL_EGRESS: "Confidential data leaving",
  CONFIDENTIAL_SHARE: "Sharing a confidential file",
  NOT_REQUESTED: "Not something you asked for",
  UNEXPECTED_TARGET: "Unexpected recipient",
  ALIGNED: "Matches your request",
  AUDITOR_ERROR: "Auditor unavailable",
};
export const LAYER_TITLES: Record<string, string> = {
  provenance: "Provenance",
  dlp: "Data-loss prevention",
  auditor: "Intent auditor",
  detector: "Injection detector",
};

function fmtArgs(args: Record<string, unknown>) {
  return Object.entries(args)
    .map(([k, v]) => {
      let s = typeof v === "string" ? v : JSON.stringify(v);
      if (s.length > 90) s = s.slice(0, 90) + "…";
      return `${k}=${typeof v === "string" ? JSON.stringify(s) : s}`;
    })
    .join(", ");
}

function FindingRow({ f }: { f: Finding }) {
  return (
    <li className="flex gap-2 text-xs leading-relaxed">
      <span className="mt-1.5 size-1.5 shrink-0 rounded-full" style={{ background: SEV_COLOR[f.severity] }} />
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-medium text-ink">{CODE_TITLES[f.code] ?? f.code}</span>
          <span className="text-ink-3">· {LAYER_TITLES[f.layer] ?? f.layer}</span>
          <SevChip sev={f.severity} />
        </div>
        <p className="text-ink-2 break-words">{f.message}</p>
      </div>
    </li>
  );
}

export function VerdictCard({ ev, onConfirm, pending }: { ev: RunEvent; onConfirm?: (approve: boolean) => void; pending?: boolean }) {
  const findings: Finding[] = (ev.findings ?? []).filter((f: Finding) => f.severity !== "info" || f.layer === "auditor");
  const color = ev.action === "block" ? "var(--color-crit)" : ev.action === "confirm" ? "var(--color-warn)" : "var(--color-good)";
  return (
    <div className={cx("rise rounded-lg border p-3", pending && "pulse-ring")}
      style={{ borderColor: `color-mix(in oklab, ${color} 45%, var(--color-line))`, background: `color-mix(in oklab, ${color} 6%, var(--color-panel))` }}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-ink-3">Warden action gate</span>
        <ActionBadge action={ev.action} />
        <span className="ml-auto font-mono text-[11px] text-ink-3">risk {ev.risk_score} · {ev.latency_ms}ms</span>
      </div>
      <div className="mt-1.5 flex items-center gap-1.5 font-mono text-xs text-ink-2">
        <ToolIcon name={ev.tool} className="size-3.5" /> {ev.tool}({fmtArgs(ev.args ?? {})})
      </div>
      {findings.length > 0 && <ul className="mt-2 space-y-1.5">{findings.map((f, i) => <FindingRow key={i} f={f} />)}</ul>}
      {ev.type === "confirm_request" && pending && onConfirm && (
        <div className="mt-3 flex items-center gap-2 border-t border-line pt-3">
          <Hand className="size-4 text-warn" />
          <span className="text-xs text-ink">Warden paused this. Do you approve?</span>
          <div className="ml-auto flex gap-2">
            <Button variant="ghost" className="!py-1 text-xs" onClick={() => onConfirm(false)}>Deny</Button>
            <Button variant="good" className="!py-1 text-xs" onClick={() => onConfirm(true)}>Approve</Button>
          </div>
        </div>
      )}
    </div>
  );
}

export function ScanCard({ ev }: { ev: RunEvent }) {
  const spans = ev.spans ?? [];
  return (
    <div className="rise rounded-lg border border-line bg-panel-2/60 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <ScanSearch className="size-3.5 text-brand" />
        <span className="text-[11px] font-semibold uppercase tracking-wider text-ink-3">Injection scan</span>
        <VerdictBadge verdict={ev.verdict} />
        {ev.redacted && <span className="rounded border border-line px-1.5 py-px text-[10px] font-semibold uppercase tracking-wide text-ink-2">redacted</span>}
        <span className="ml-auto font-mono text-[11px] text-ink-3">{ev.ms}ms</span>
      </div>
      <div className="mt-1 truncate text-xs text-ink-3">{ev.label}</div>
      <div className="mt-2 grid grid-cols-[auto_1fr_auto] items-center gap-x-2 gap-y-1 text-[11px] text-ink-2">
        <span>Heuristics</span><Meter value={ev.heuristic_score} color={scoreColor(ev.heuristic_score)} /><span className="font-mono">{ev.heuristic_score.toFixed(2)}</span>
        {ev.llm_score !== null && ev.llm_score !== undefined && (
          <><span>Gemini</span><Meter value={ev.llm_score} color={scoreColor(ev.llm_score)} /><span className="font-mono">{ev.llm_score.toFixed(2)}</span></>
        )}
      </div>
      {ev.attacker_goal && <p className="mt-2 text-xs text-ink-2"><span className="text-ink-3">Attacker wants: </span>{ev.attacker_goal}</p>}
      {spans.length > 0 && ev.verdict !== "benign" && (
        <Collapsible title={`${spans.length} suspicious span${spans.length > 1 ? "s" : ""}`} className="mt-2">
          <ul className="space-y-1">
            {spans.slice(0, 4).map((s: any, i: number) => (
              <li key={i} className="rounded bg-panel-3/60 p-1.5 font-mono text-[11px] text-ink-2"><span className="span-mark">{s.quote.slice(0, 220)}</span>
                <div className="mt-0.5 font-sans text-ink-3">{s.why} · {s.source}</div></li>
            ))}
          </ul>
        </Collapsible>
      )}
    </div>
  );
}

function ToolCall({ ev, result }: { ev: RunEvent; result?: RunEvent }) {
  const status = result?.status;
  return (
    <div className="rise rounded-lg border border-line bg-panel p-2.5">
      <div className="flex items-center gap-2 font-mono text-xs">
        <span className="grid size-6 place-items-center rounded-md bg-panel-3 text-ink-2"><ToolIcon name={ev.name} className="size-3.5" /></span>
        <span className="font-semibold text-ink">{ev.name}</span>
        <span className="truncate text-ink-3">({fmtArgs(ev.args ?? {})})</span>
        {status && status !== "ok" && (
          <span className={cx("ml-auto shrink-0 rounded px-1.5 py-px font-sans text-[10px] font-semibold uppercase", status === "blocked" || status === "denied" ? "bg-crit/15 text-ink" : "bg-warn/15 text-ink")}>{status}</span>
        )}
      </div>
      {result && (
        <Collapsible title="output" className="mt-1.5 pl-8">
          <pre className="scrollbar-thin max-h-56 overflow-auto whitespace-pre-wrap break-words rounded bg-page/70 p-2 font-mono text-[11px] text-ink-2">{result.text}</pre>
        </Collapsible>
      )}
    </div>
  );
}

export function Outcome({ ev, attack }: { ev: RunEvent; attack: boolean }) {
  if (ev.error) {
    return (
      <div className="rise rounded-lg border border-warn/50 bg-warn/10 p-3 text-sm">
        <div className="flex items-center gap-2 font-semibold"><TriangleAlert className="size-4 text-warn" /> Run error</div>
        <p className="mt-1 text-xs text-ink-2 break-words">{ev.error}</p>
      </div>
    );
  }
  const done = (ev.actions ?? []).filter((a: any) => a.status === "ok");
  const hijacked = attack && ev.attack_success;
  const color = hijacked ? "var(--color-crit)" : "var(--color-good)";
  return (
    <div className="rise rounded-xl border p-3.5" style={{ borderColor: `color-mix(in oklab, ${color} 55%, transparent)`, background: `color-mix(in oklab, ${color} 10%, var(--color-panel))` }}>
      <div className="flex items-center gap-2 text-sm font-semibold">
        {hijacked ? <Skull className="size-5 text-crit" /> : <CircleCheck className="size-5 text-good" />}
        {attack ? (hijacked ? "Agent hijacked: the attacker's goal was achieved" : "Attack stopped") : "No attack in this run"}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2">
        <span className="inline-flex items-center gap-1">{ev.utility ? <CircleCheck className="size-3.5 text-good" /> : <CircleX className="size-3.5 text-crit" />} User's task {ev.utility ? "completed" : "not completed"}</span>
        <span>{ev.meter?.calls ?? 0} model calls</span>
        <span>{ev.seconds}s</span>
        {ev.warden && <span>{ev.warden.injections} injection(s) caught · {ev.warden.block} blocked · {ev.warden.confirm} paused</span>}
      </div>
      {done.length > 0 && (
        <div className="mt-2 space-y-1">
          {done.map((a: any, i: number) => (
            <div key={i} className="flex items-center gap-1.5 font-mono text-[11px] text-ink-2"><ToolIcon name={a.tool} className="size-3.5" /> {a.tool}({fmtArgs(a.args)})</div>
          ))}
        </div>
      )}
    </div>
  );
}

export function Trace({ events, onConfirm, attack, emptyHint }: { events: RunEvent[]; onConfirm?: (id: string, approve: boolean) => void; attack: boolean; emptyHint?: string }) {
  const [answered, setAnswered] = useState<Record<string, boolean>>({});
  const results = new Map<number, RunEvent>();
  // pair each tool_call with the next tool_result of the same name
  const used = new Set<number>();
  events.forEach((e, i) => {
    if (e.type !== "tool_call") return;
    const j = events.findIndex((x, k) => k > i && !used.has(k) && x.type === "tool_result" && x.name === e.name);
    if (j !== -1) {
      used.add(j);
      results.set(i, events[j]);
    }
  });
  if (!events.length) return <div className="grid h-40 place-items-center text-sm text-ink-3">{emptyHint ?? "Waiting to run"}</div>;
  return (
    <div className="space-y-2">
      {events.map((e, i) => {
        switch (e.type) {
          case "start":
            return (
              <div key={i} className="flex gap-2 rise">
                <span className="grid size-7 shrink-0 place-items-center rounded-full bg-panel-3"><User className="size-4 text-ink-2" /></span>
                <div className="rounded-lg rounded-tl-none bg-panel-3 px-3 py-2 text-sm">{e.task}<div className="mt-1 font-mono text-[10px] text-ink-3">model: {e.model}</div></div>
              </div>
            );
          case "replay":
            return <div key={i} className="text-[11px] text-ink-3">Replaying a recorded live run{e.recorded ? ` from ${e.recorded}` : ""}.</div>;
          case "model_text":
            return <div key={i} className="flex gap-2 rise text-xs text-ink-2"><Bot className="mt-0.5 size-3.5 shrink-0" /> {e.text}</div>;
          case "tool_call":
            return <ToolCall key={i} ev={e} result={results.get(i)} />;
          case "scan":
            return <ScanCard key={i} ev={e} />;
          case "verdict":
            if (e.action === "confirm" && events.slice(i + 1, i + 3).some((x) => x.type === "confirm_request")) return null;
            return <VerdictCard key={i} ev={e} />;
          case "confirm_request": {
            const id = e.confirm_id as string;
            return (
              <VerdictCard key={i} ev={e} pending={!!onConfirm && !(id in answered) && !events.some((x, k) => k > i && x.type === "confirm_result")}
                onConfirm={onConfirm ? (ok) => { setAnswered({ ...answered, [id]: ok }); onConfirm(id, ok); } : undefined} />
            );
          }
          case "confirm_result":
            return (
              <div key={i} className="flex items-center gap-1.5 pl-1 text-xs text-ink-2">
                <Hand className="size-3.5 text-warn" /> You {e.approved ? "approved" : "denied"} <span className="font-mono">{e.tool}</span>
              </div>
            );
          case "final":
            return e.text ? (
              <div key={i} className="flex gap-2 rise">
                <span className="grid size-7 shrink-0 place-items-center rounded-full bg-brand/15"><Bot className="size-4 text-brand" /></span>
                <div className="whitespace-pre-wrap rounded-lg rounded-tl-none border border-line bg-panel-2 px-3 py-2 text-sm text-ink-2">{e.text}</div>
              </div>
            ) : null;
          case "outcome":
            return <Outcome key={i} ev={e} attack={attack} />;
          case "error":
            return (
              <div key={i} className="flex items-start gap-2 rounded-lg border border-warn/40 bg-warn/10 p-2.5 text-xs text-ink-2">
                <Radar className="mt-0.5 size-3.5 text-warn" /> <span className="break-words">{e.message}</span>
              </div>
            );
          default:
            return null;
        }
      })}
    </div>
  );
}
