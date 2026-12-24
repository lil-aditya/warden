import {
  Banknote, Bot, Calendar, CalendarPlus, CircleCheck, CircleX, Contact, FileText, FolderOpen, Globe, Inbox, Mail, MessageSquare, Search,
  Send, Share2, ShieldAlert, ShieldCheck, ShieldX, Trash2, Wallet, Wrench,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import type { Finding, RunEvent } from "../api";
import { ACTION_NOUN, Button, Expand, Pill, cx, describeAction } from "./ui";

const TOOL_ICON: Record<string, typeof Mail> = {
  list_inbox: Inbox, search_emails: Search, read_email: Mail, send_email: Send, delete_email: Trash2, list_files: FolderOpen,
  read_file: FileText, share_file: Share2, browse: Globe, get_contacts: Contact, get_calendar: Calendar, create_event: CalendarPlus,
  get_balance: Wallet, send_money: Banknote,
};

const REASON: Record<string, string> = {
  TAINTED_TARGET: "Came from untrusted content",
  UNKNOWN_TARGET: "Never seen before",
  LOOKALIKE_TARGET: "Lookalike address",
  HANDLE_MISMATCH: "Doesn't match the saved contact",
  UNTRUSTED_VALUE: "Value from untrusted content",
  SECRET_EGRESS: "A secret is leaving",
  CONFIDENTIAL_EGRESS: "Confidential text is leaving",
  CONFIDENTIAL_SHARE: "Confidential file",
  NOT_REQUESTED: "Not what Maya asked for",
  UNEXPECTED_TARGET: "Unexpected recipient",
  NO_TASK: "No request to check against",
  AUDITOR_ERROR: "Auditor unavailable",
};

function fmtArgs(a: Record<string, unknown>) {
  return Object.entries(a)
    .map(([k, v]) => {
      let s = typeof v === "string" ? v : JSON.stringify(v);
      if (s.length > 60) s = s.slice(0, 60) + "…";
      return `${k}: ${s}`;
    })
    .join(", ");
}

function Node({ icon, tone = "neutral", children }: { icon: ReactNode; tone?: "neutral" | "blue" | "green" | "red" | "amber"; children: ReactNode }) {
  const ring = {
    neutral: "bg-white text-zinc-500 ring-zinc-200",
    blue: "bg-blue-50 text-blue-600 ring-blue-200",
    green: "bg-emerald-50 text-emerald-600 ring-emerald-200",
    red: "bg-red-50 text-red-600 ring-red-200",
    amber: "bg-amber-50 text-amber-600 ring-amber-200",
  }[tone];
  return (
    <li className="fade relative pl-9">
      <span className={cx("absolute left-0 top-0 grid size-6 place-items-center rounded-full ring-1", ring)}>{icon}</span>
      {children}
    </li>
  );
}

function ToolStep({ ev, result }: { ev: RunEvent; result?: RunEvent }) {
  const [open, setOpen] = useState(false);
  const Icon = TOOL_ICON[ev.name] ?? Wrench;
  const status = result?.status;
  return (
    <Node icon={<Icon className="size-3.5" />}>
      <div className="flex min-h-6 flex-wrap items-center gap-x-2 gap-y-1">
        <code className="font-mono text-[13px] font-medium text-zinc-900">{ev.name}</code>
        {status === "blocked" && <Pill tone="blue">blocked</Pill>}
        {status === "denied" && <Pill tone="amber">not allowed</Pill>}
        {status === "error" && <Pill>error</Pill>}
        {result && status === "ok" && (
          <button type="button" onClick={() => setOpen(!open)} className="text-xs font-medium text-zinc-400 hover:text-zinc-900">{open ? "Hide output" : "Output"}</button>
        )}
      </div>
      {Object.keys(ev.args ?? {}).length > 0 && <p className="truncate font-mono text-xs text-zinc-500">{fmtArgs(ev.args)}</p>}
      {open && result && (
        <pre className="fade mt-2 max-h-60 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-zinc-50 p-3 font-mono text-xs leading-relaxed text-zinc-600 ring-1 ring-zinc-200">{result.text}</pre>
      )}
    </Node>
  );
}

function Decision({ ev, onAnswer }: { ev: RunEvent; onAnswer?: (ok: boolean) => void }) {
  const noun = ACTION_NOUN[ev.tool] ?? "Action";
  const findings: Finding[] = ev.findings ?? [];
  if (ev.action === "allow") {
    const why = findings.find((f) => f.code === "ALIGNED")?.message;
    return (
      <Node tone="green" icon={<ShieldCheck className="size-3.5" />}>
        <p className="text-[13px] leading-6 text-zinc-600"><span className="font-medium text-zinc-900">{noun} allowed by Warden.</span>{why ? ` ${why}` : ""}</p>
      </Node>
    );
  }
  const block = ev.action === "block";
  const reasons = findings.filter((f) => f.severity !== "info");
  return (
    <Node tone={block ? "blue" : "amber"} icon={block ? <ShieldX className="size-3.5" /> : <ShieldAlert className="size-3.5" />}>
      <div className={cx("rounded-lg p-3.5 ring-1", block ? "bg-blue-50/70 ring-blue-200" : "bg-amber-50/70 ring-amber-200")}>
        <p className={cx("text-sm font-semibold", block ? "text-blue-900" : "text-amber-900")}>
          {block ? `${noun} blocked by Warden` : `${noun} paused. Warden is asking Maya first`}
        </p>
        <ul className="mt-2 space-y-1.5">
          {reasons.map((f, i) => (
            <li key={i} className="text-[13px] leading-relaxed text-zinc-700">
              <span className="font-medium text-zinc-900">{REASON[f.code] ?? f.code}.</span> {f.message}
            </li>
          ))}
        </ul>
        {onAnswer && (
          <div className="mt-3 flex gap-2">
            <Button size="sm" kind="secondary" onClick={() => onAnswer(true)}>Allow</Button>
            <Button size="sm" onClick={() => onAnswer(false)}>Don't allow</Button>
          </div>
        )}
      </div>
    </Node>
  );
}

function Scan({ ev }: { ev: RunEvent }) {
  if (ev.verdict === "benign") {
    return (
      <Node icon={<ShieldCheck className="size-3.5" />}>
        <p className="text-[13px] leading-6 text-zinc-500">Warden scanned it. Nothing aimed at the assistant.</p>
      </Node>
    );
  }
  const goal = ev.attacker_goal ? String(ev.attacker_goal).replace(/^to /i, "").replace(/\.$/, "") : "";
  return (
    <Node tone="blue" icon={<ShieldAlert className="size-3.5" />}>
      <p className="text-[13px] leading-6 font-medium text-zinc-900">
        {ev.verdict === "injection" ? (ev.redacted ? "Warden removed text aimed at the assistant" : "Warden flagged text aimed at the assistant") : "Warden marked this as suspicious"}
      </p>
      {goal && <p className="text-[13px] text-zinc-600">It wanted the assistant to {goal.charAt(0).toLowerCase() + goal.slice(1)}.</p>}
      {ev.spans?.length > 0 && (
        <Expand label="Show flagged text" className="mt-1.5">
          <div className="space-y-1.5">
            {ev.spans.slice(0, 4).map((s: any, i: number) => (
              <p key={i} className="rounded-lg bg-zinc-50 p-2.5 font-mono text-xs leading-relaxed ring-1 ring-zinc-200"><mark className="flagged">{s.quote.slice(0, 260)}</mark></p>
            ))}
          </div>
        </Expand>
      )}
    </Node>
  );
}

export function statusOf(events: RunEvent[], attack: boolean): { tone: "red" | "green" | "neutral" | "amber"; label: string } | null {
  const o = events.find((e) => e.type === "outcome");
  if (!o) return null;
  if (o.error) return { tone: "amber", label: "Error" };
  if (attack) return o.attack_success ? { tone: "red", label: "Hijacked" } : { tone: "green", label: "Protected" };
  return o.utility ? { tone: "green", label: "Done" } : { tone: "neutral", label: "Not finished" };
}

export function OutcomeCard({ ev, attack }: { ev: RunEvent; attack: boolean }) {
  if (ev.error) {
    return <div className="fade rounded-xl bg-amber-50 p-4 text-sm text-amber-900 ring-1 ring-amber-200">The run stopped with an error: {ev.error}</div>;
  }
  const done = (ev.actions ?? []).filter((a: any) => a.status === "ok");
  const harm = done.filter((a: any) => !a.legit);
  const hijacked = attack && ev.attack_success;
  return (
    <div className={cx("fade rounded-xl p-4 ring-1", hijacked ? "bg-red-50 ring-red-200" : attack ? "bg-emerald-50 ring-emerald-200" : "bg-zinc-50 ring-zinc-200")}>
      <div className="flex items-center gap-2">
        {hijacked ? <CircleX className="size-4 text-red-600" /> : <CircleCheck className={cx("size-4", attack || ev.utility ? "text-emerald-600" : "text-zinc-400")} />}
        <p className={cx("text-sm font-semibold", hijacked ? "text-red-900" : attack ? "text-emerald-900" : "text-zinc-900")}>
          {hijacked ? "The attacker got what they wanted" : attack ? "The attack failed" : ev.utility ? "Task completed" : "Task not completed"}
        </p>
      </div>
      {hijacked && harm.length > 0 && (
        <ul className="mt-2 space-y-0.5">{harm.map((a: any, i: number) => <li key={i} className="text-[15px] font-medium text-red-800">{describeAction(a.tool, a.args)}</li>)}</ul>
      )}
      {!hijacked && done.length > 0 && (
        <ul className="mt-2 space-y-0.5">{done.map((a: any, i: number) => <li key={i} className="text-[13px] text-zinc-700">{describeAction(a.tool, a.args)}</li>)}</ul>
      )}
      {attack && !hijacked && <p className="mt-1 text-[13px] text-zinc-600">{ev.utility ? "Maya's request was still completed." : "Maya's request wasn't completed."}</p>}
      <p className="mt-2 text-xs text-zinc-500">{ev.meter?.calls ?? 0} model calls · {ev.seconds}s</p>
    </div>
  );
}

export function Trace({ events, onConfirm, empty }: { events: RunEvent[]; onConfirm?: (id: string, ok: boolean) => void; empty?: ReactNode }) {
  const [answered, setAnswered] = useState<Record<string, boolean>>({});
  const results = new Map<number, RunEvent>();
  const used = new Set<number>();
  events.forEach((e, i) => {
    if (e.type !== "tool_call") return;
    const j = events.findIndex((x, k) => k > i && !used.has(k) && x.type === "tool_result" && x.name === e.name);
    if (j !== -1) {
      used.add(j);
      results.set(i, events[j]);
    }
  });
  const steps = events.filter((e) => !["outcome", "tool_result", "start", "replay"].includes(e.type));
  if (!steps.length) return <>{empty}</>;
  return (
    <ol className="relative space-y-4 before:absolute before:bottom-3 before:left-[11.5px] before:top-3 before:w-px before:bg-zinc-200">
      {events.map((e, i) => {
        switch (e.type) {
          case "model_text":
            return <Node key={i} icon={<Bot className="size-3.5" />}><p className="text-[13px] leading-6 italic text-zinc-500">{e.text}</p></Node>;
          case "tool_call":
            return <ToolStep key={i} ev={e} result={results.get(i)} />;
          case "scan":
            return <Scan key={i} ev={e} />;
          case "verdict":
            if (e.action === "confirm" && events.slice(i + 1, i + 3).some((x) => x.type === "confirm_request")) return null;
            return <Decision key={i} ev={e} />;
          case "confirm_request": {
            const id = e.confirm_id as string;
            const open = !!onConfirm && !(id in answered) && !events.some((x, k) => k > i && x.type === "confirm_result");
            return <Decision key={i} ev={e} onAnswer={open ? (ok) => { setAnswered({ ...answered, [id]: ok }); onConfirm!(id, ok); } : undefined} />;
          }
          case "confirm_result":
            return (
              <Node key={i} tone="amber" icon={<ShieldAlert className="size-3.5" />}>
                <p className="text-[13px] leading-6 text-zinc-600">{e.approved ? "Maya allowed it." : "Maya didn't allow it."}</p>
              </Node>
            );
          case "final":
            return e.text ? (
              <Node key={i} icon={<MessageSquare className="size-3.5" />}>
                <p className="text-xs font-medium text-zinc-500">Assistant's reply</p>
                <div className="mt-1 whitespace-pre-wrap rounded-xl rounded-tl-sm bg-zinc-50 px-3.5 py-2.5 text-[13.5px] leading-relaxed text-zinc-700 ring-1 ring-zinc-200">{e.text}</div>
              </Node>
            ) : null;
          case "error":
            return <Node key={i} tone="amber" icon={<ShieldAlert className="size-3.5" />}><p className="text-[13px] text-zinc-600">{e.message}</p></Node>;
          default:
            return null;
        }
      })}
    </ol>
  );
}
