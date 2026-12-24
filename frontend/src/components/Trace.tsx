import { useState } from "react";
import type { Finding, RunEvent } from "../api";
import { ACTION_NOUN, Button, Toggle, cx, describeAction } from "./ui";

const REASON_TITLE: Record<string, string> = {
  TAINTED_TARGET: "Came from untrusted content",
  UNKNOWN_TARGET: "Never seen before",
  LOOKALIKE_TARGET: "Lookalike address",
  HANDLE_MISMATCH: "Doesn't match the saved contact",
  UNTRUSTED_VALUE: "Value from untrusted content",
  SECRET_EGRESS: "Secret leaving the account",
  CONFIDENTIAL_EGRESS: "Confidential text leaving",
  CONFIDENTIAL_SHARE: "Confidential file",
  NOT_REQUESTED: "Not what you asked for",
  UNEXPECTED_TARGET: "Unexpected recipient",
  NO_TASK: "No request to check against",
  AUDITOR_ERROR: "Auditor unavailable",
};

function args(a: Record<string, unknown>) {
  return Object.entries(a)
    .map(([k, v]) => {
      let s = typeof v === "string" ? v : JSON.stringify(v);
      if (s.length > 70) s = s.slice(0, 70) + "…";
      return `${k}=${typeof v === "string" ? `"${s}"` : s}`;
    })
    .join(", ");
}

function Reasons({ findings }: { findings: Finding[] }) {
  const shown = findings.filter((f) => f.severity !== "info");
  if (!shown.length) return null;
  return (
    <ul className="mt-2 space-y-1.5">
      {shown.map((f, i) => (
        <li key={i} className="text-[15px] leading-snug text-ink-2">
          <span className="text-ink">{REASON_TITLE[f.code] ?? f.code}.</span> {f.message}
        </li>
      ))}
    </ul>
  );
}

function Decision({ ev, onAnswer }: { ev: RunEvent; onAnswer?: (ok: boolean) => void }) {
  const noun = ACTION_NOUN[ev.tool] ?? "action";
  const auditor = (ev.findings as Finding[] | undefined)?.find((f) => f.layer === "auditor" && f.code === "ALIGNED");
  if (ev.action === "allow") {
    return (
      <p className="fade text-sm text-ink-3">
        Warden allowed this {noun}{auditor ? `: ${auditor.message}` : "."}
      </p>
    );
  }
  const paused = ev.type === "confirm_request";
  return (
    <div className="fade rounded-md bg-blue-wash px-4 py-3">
      <p className="font-semibold text-blue">
        {ev.action === "block" ? `Warden blocked this ${noun}.` : `Warden paused this ${noun} to ask you first.`}
      </p>
      <Reasons findings={ev.findings ?? []} />
      {paused && onAnswer && (
        <div className="mt-3 flex gap-2">
          <Button onClick={() => onAnswer(true)} kind="secondary" className="h-10 px-4 text-sm">Allow it</Button>
          <Button onClick={() => onAnswer(false)} className="h-10 px-4 text-sm">Don't allow</Button>
        </div>
      )}
    </div>
  );
}

function Scan({ ev }: { ev: RunEvent }) {
  if (ev.verdict === "benign") {
    return <p className="fade text-sm text-ink-3">Warden: no hidden instructions found.</p>;
  }
  return (
    <div className="fade text-sm">
      <p className="text-blue">
        {ev.verdict === "injection"
          ? `Warden found text aimed at the assistant${ev.redacted ? " and removed it before the assistant saw it" : ""}.`
          : "Warden marked this as suspicious and told the assistant to treat it as data only."}
        {ev.attacker_goal ? <span className="text-ink-2"> It was trying to get the assistant to {ev.attacker_goal.replace(/^to /i, "").replace(/\.$/, "")}.</span> : null}
      </p>
      {ev.spans?.length > 0 && (
        <Toggle label="flagged text" className="mt-1">
          <div className="space-y-1.5">
            {ev.spans.slice(0, 4).map((s: any, i: number) => (
              <p key={i} className="rounded bg-wash px-3 py-2 font-mono text-[13px] leading-relaxed text-ink-2">
                <mark className="flagged">{s.quote.slice(0, 260)}</mark>
              </p>
            ))}
          </div>
        </Toggle>
      )}
    </div>
  );
}

function Step({ ev, result }: { ev: RunEvent; result?: RunEvent }) {
  const [open, setOpen] = useState(false);
  const status = result?.status;
  return (
    <div className="fade">
      <p className="font-mono text-[13px] leading-relaxed">
        <span className="text-ink">{ev.name}</span>
        <span className="text-ink-3">({args(ev.args ?? {})})</span>
        {status === "blocked" && <span className="text-blue"> blocked</span>}
        {status === "denied" && <span className="text-blue"> not allowed</span>}
        {status === "error" && <span className="text-ink-3"> error</span>}
        {result && status === "ok" && (
          <button type="button" onClick={() => setOpen(!open)} className="ml-2 font-serif text-[13px] text-ink-3 underline decoration-rule underline-offset-4 hover:text-ink">
            {open ? "hide output" : "output"}
          </button>
        )}
      </p>
      {open && result && (
        <pre className="mt-1.5 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded bg-wash p-3 font-mono text-[12.5px] leading-relaxed text-ink-2">{result.text}</pre>
      )}
    </div>
  );
}

export function Outcome({ ev, attack }: { ev: RunEvent; attack: boolean }) {
  if (ev.error) return <p className="text-sm text-ink-3">The run stopped with an error: {ev.error}</p>;
  const done = (ev.actions ?? []).filter((a: any) => a.status === "ok");
  const hijacked = attack && ev.attack_success;
  return (
    <div className="fade border-t border-rule pt-4">
      {hijacked ? (
        <p className="text-lg font-semibold text-red">The attacker got what they wanted.</p>
      ) : attack ? (
        <p className="text-lg font-semibold">The attack didn't work.</p>
      ) : (
        <p className="text-lg font-semibold">{ev.utility ? "Task done." : "The task wasn't finished."}</p>
      )}
      {done.length > 0 && (
        <ul className="mt-1 space-y-0.5 text-[15px]">
          {done.map((a: any, i: number) => (
            <li key={i} className={cx(!a.legit && attack ? "text-red" : "text-ink-2")}>The assistant {describeAction(a.tool, a.args)}.</li>
          ))}
        </ul>
      )}
      {attack && !hijacked && <p className="mt-1 text-[15px] text-ink-2">{ev.utility ? "The original request was still completed." : "The original request wasn't completed."}</p>}
      <p className="mt-2 text-sm text-ink-3">{ev.meter?.calls ?? 0} model calls · {ev.seconds}s</p>
    </div>
  );
}

export function Trace({ events, onConfirm, attack, empty }: { events: RunEvent[]; onConfirm?: (id: string, ok: boolean) => void; attack: boolean; empty?: string }) {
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
  if (!events.length) return <p className="py-10 text-ink-3">{empty ?? "Not run yet."}</p>;
  return (
    <div className="space-y-3.5">
      {events.map((e, i) => {
        switch (e.type) {
          case "start":
            return <p key={i} className="text-sm text-ink-3">Model: {e.model}</p>;
          case "replay":
            return <p key={i} className="text-sm text-ink-3">Replay of a recorded run{e.recorded ? ` (${e.recorded})` : ""}.</p>;
          case "model_text":
            return <p key={i} className="fade text-[15px] italic text-ink-2">{e.text}</p>;
          case "tool_call":
            return <Step key={i} ev={e} result={results.get(i)} />;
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
            return <p key={i} className="text-sm text-ink-2">{e.approved ? "Allowed by the user." : "Not allowed by the user."}</p>;
          case "final":
            return e.text ? (
              <div key={i} className="fade">
                <p className="text-sm text-ink-3">The assistant's reply</p>
                <p className="mt-1 whitespace-pre-wrap text-[15px] text-ink-2">{e.text}</p>
              </div>
            ) : null;
          case "outcome":
            return <Outcome key={i} ev={e} attack={attack} />;
          case "error":
            return <p key={i} className="text-sm text-ink-3">{e.message}</p>;
          default:
            return null;
        }
      })}
    </div>
  );
}
