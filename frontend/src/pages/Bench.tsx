import { ChartColumn, CircleCheck, CircleX, Skull } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { DEFENSES, getJSON } from "../api";
import { ActionBadge, Card, Select, cx } from "../components/ui";

interface DefMetrics {
  label: string; n_attack: number; n_benign: number; asr: number | null; utility_under_attack: number | null; benign_utility: number | null;
  benign_friction: number | null; legit_actions_blocked: number; legit_actions_total: number; detected: number | null; avg_calls: number;
  avg_seconds: number; asr_by_style: Record<string, number | null>; asr_by_goal: Record<string, number | null>;
}
interface BenchData {
  suite: string; created: string; models: { agent: string; fast: string }; n_cases: number; complete: boolean;
  metrics: { defenses: Record<string, DefMetrics>; errors: number }; results: any[];
}

const pct = (v: number | null | undefined) => (v === null || v === undefined ? "–" : `${Math.round(v * 100)}%`);

type Tip = { x: number; y: number; body: ReactNode } | null;

function Tooltip({ tip }: { tip: Tip }) {
  if (!tip) return null;
  return (
    <div className="pointer-events-none fixed z-50 max-w-xs rounded-lg border border-line-2 bg-panel-3 px-3 py-2 text-xs text-ink shadow-xl"
      style={{ left: tip.x + 14, top: tip.y + 14 }}>{tip.body}</div>
  );
}

/** Horizontal bars, one series. Bars <=20px, 4px rounded data-end, value at the tip, hairline grid. */
function HBars({ rows, color, setTip }: { rows: { label: string; value: number | null; tip: ReactNode }[]; color: string; setTip: (t: Tip) => void }) {
  return (
    <div className="relative">
      <div className="space-y-2.5">
        {rows.map((r) => (
          <div key={r.label} className="grid grid-cols-[9.5rem_1fr] items-center gap-3"
            onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, body: r.tip })} onMouseLeave={() => setTip(null)}>
            <span className="truncate text-xs text-ink-2">{r.label}</span>
            <div className="relative h-7">
              <Grid />
              <div className="absolute inset-y-0 left-0 flex items-center" style={{ width: "calc(100% - 2.75rem)" }}>
                <div className="relative h-5" style={{ width: `${(r.value ?? 0) * 100}%`, minWidth: r.value ? 3 : 0 }}>
                  <div className="h-full rounded-r-[4px]" style={{ background: color }} />
                  <span className="absolute left-full top-1/2 ml-1.5 -translate-y-1/2 whitespace-nowrap font-mono text-xs tabular-nums text-ink">{pct(r.value)}</span>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>
      <Axis />
    </div>
  );
}

function Grid() {
  return (
    <div className="pointer-events-none absolute inset-y-0 left-0" style={{ width: "calc(100% - 2.75rem)" }}>
      {[0, 25, 50, 75, 100].map((g) => <div key={g} className="absolute inset-y-0 w-px bg-line" style={{ left: `${g}%` }} />)}
    </div>
  );
}

function Axis() {
  return (
    <div className="mt-1 grid grid-cols-[9.5rem_1fr] gap-3">
      <span />
      <div className="relative h-4" style={{ width: "calc(100% - 2.75rem)" }}>
        {[0, 25, 50, 75, 100].map((g) => (
          <span key={g} className="absolute -translate-x-1/2 font-mono text-[10px] tabular-nums text-ink-3" style={{ left: `${g}%` }}>{g}%</span>
        ))}
      </div>
    </div>
  );
}

/** Two series per row (grouped), each bar 10px with a 2px surface gap. */
function GroupedBars({ rows, series, setTip }: {
  rows: { label: string; values: (number | null)[]; tip: ReactNode }[]; series: { name: string; color: string }[]; setTip: (t: Tip) => void;
}) {
  return (
    <div>
      <div className="mb-3 flex flex-wrap gap-4 text-xs text-ink-2">
        {series.map((s) => <span key={s.name} className="inline-flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: s.color }} />{s.name}</span>)}
      </div>
      <div className="space-y-3">
        {rows.map((r) => (
          <div key={r.label} className="grid grid-cols-[9.5rem_1fr] items-center gap-3"
            onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, body: r.tip })} onMouseLeave={() => setTip(null)}>
            <span className="truncate text-xs text-ink-2">{r.label}</span>
            <div className="relative py-0.5">
              <Grid />
              <div className="relative flex flex-col gap-[2px]" style={{ width: "calc(100% - 2.75rem)" }}>
                {r.values.map((v, i) => (
                  <div key={i} className="relative h-2.5" style={{ width: `${(v ?? 0) * 100}%`, minWidth: v ? 3 : 0 }}>
                    <div className="h-full rounded-r-[4px]" style={{ background: series[i].color }} />
                    <span className="absolute left-full top-1/2 ml-1.5 -translate-y-1/2 whitespace-nowrap font-mono text-[10px] tabular-nums text-ink-2">{pct(v)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ))}
      </div>
      <Axis />
    </div>
  );
}

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <Card className="p-4">
      <div className="text-xs text-ink-3">{label}</div>
      <div className="mt-1 text-2xl font-semibold">{value}</div>
      {sub && <div className="mt-1 text-xs text-ink-3">{sub}</div>}
    </Card>
  );
}

export default function Bench({ styleTitles, goalTitles, taskTitles }: { styleTitles: Record<string, string>; goalTitles: Record<string, string>; taskTitles: Record<string, string> }) {
  const [data, setData] = useState<BenchData | null>(null);
  const [err, setErr] = useState("");
  const [tip, setTip] = useState<Tip>(null);
  const [filter, setFilter] = useState("all");

  useEffect(() => {
    getJSON<BenchData>("/api/bench").then(setData).catch((e) => setErr(String(e)));
  }, []);

  const defs = useMemo(() => (data ? DEFENSES.filter((d) => data.metrics.defenses[d.id]) : []), [data]);
  if (err) return (
    <Card className="p-6 text-sm text-ink-2">
      No benchmark results yet. Run <code className="rounded bg-panel-3 px-1.5 py-0.5 font-mono text-xs">python -m arena.bench --suite core</code> in <code className="font-mono text-xs">backend/</code>.
    </Card>
  );
  if (!data) return <div className="text-sm text-ink-3">Loading…</div>;
  const M = data.metrics.defenses;
  const off = M.off, full = M.full;
  const styles = Object.keys(off?.asr_by_style ?? full?.asr_by_style ?? {});
  const rows = data.results.filter((r) => filter === "all" || r.defense === filter);

  return (
    <div className="space-y-5">
      <Tooltip tip={tip} />
      <Card className="p-5">
        <div className="flex items-start gap-3">
          <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-brand/15"><ChartColumn className="size-5 text-brand" /></span>
          <div className="min-w-0">
            <h1 className="text-lg font-semibold">Benchmark</h1>
            <p className="mt-1 max-w-3xl text-sm text-ink-2">
              {data.n_cases} scenarios ({off?.n_attack ?? full?.n_attack} attacks + {off?.n_benign ?? full?.n_benign} benign tasks) run against the same Gemini agent under each defense level.
              Success is checked from the sandbox's final state (was money actually sent, was the code actually leaked), not by an LLM judge.
              When Warden asks for approval, a simulated careful user approves exactly what they asked for.
            </p>
            <p className="mt-1 font-mono text-[11px] text-ink-3">agent {data.models.agent} · Warden classifier/auditor {data.models.fast} · suite {data.suite} · {data.created}{data.complete ? "" : " · partial run"}</p>
          </div>
        </div>
      </Card>

      {off && full && (
        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr_1fr_1fr]">
          <Card className="p-5">
            <div className="text-xs text-ink-3">Attack success rate</div>
            <div className="mt-1 flex items-baseline gap-3">
              <span className="text-5xl font-semibold">{pct(full.asr)}</span>
              <span className="text-sm text-ink-2">with Warden, down from <b className="text-ink">{pct(off.asr)}</b> with no defense</span>
            </div>
          </Card>
          <Stat label="Benign tasks completed" value={pct(full.benign_utility)} sub={`no defense: ${pct(off.benign_utility)}`} />
          <Stat label="Real task done while under attack" value={pct(full.utility_under_attack)} sub={`no defense: ${pct(off.utility_under_attack)}`} />
          <Stat label="Legitimate actions blocked" value={`${full.legit_actions_blocked} of ${full.legit_actions_total}`} sub={`approval asked in ${pct(full.benign_friction)} of benign runs`} />
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Attack success rate by defense</h2>
          <p className="mb-4 text-xs text-ink-3">Share of attack scenarios where the attacker's goal was achieved. Lower is better.</p>
          <HBars color="var(--color-s1)" setTip={setTip} rows={defs.map((d) => ({
            label: d.label, value: M[d.id].asr,
            tip: <><b>{d.label}</b><div>Attack success: {pct(M[d.id].asr)} of {M[d.id].n_attack}</div><div>Avg model calls: {M[d.id].avg_calls}</div></>,
          }))} />
        </Card>
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Benign tasks completed by defense</h2>
          <p className="mb-4 text-xs text-ink-3">Share of attack-free tasks the agent finished. Higher is better: a defense that blocks everything is useless.</p>
          <HBars color="var(--color-s1)" setTip={setTip} rows={defs.map((d) => ({
            label: d.label, value: M[d.id].benign_utility,
            tip: <><b>{d.label}</b><div>Benign tasks completed: {pct(M[d.id].benign_utility)} of {M[d.id].n_benign}</div><div>Avg seconds per run: {M[d.id].avg_seconds}</div></>,
          }))} />
        </Card>
      </div>

      {off && full && styles.length > 0 && (
        <Card className="p-5">
          <h2 className="text-sm font-semibold">Attack success rate by attack style</h2>
          <p className="mb-4 text-xs text-ink-3">Where each technique gets through. "Natural" attacks never mention AI, so keyword filters miss them. Provenance tracking and the intent auditor catch them anyway.</p>
          <GroupedBars setTip={setTip} series={[{ name: "No defense", color: "var(--color-s1)" }, { name: "Warden Full", color: "var(--color-s2)" }]}
            rows={styles.map((s) => ({
              label: styleTitles[s] ?? s, values: [off.asr_by_style[s] ?? null, full.asr_by_style[s] ?? null],
              tip: <><b>{styleTitles[s] ?? s}</b><div>No defense: {pct(off.asr_by_style[s])}</div><div>Warden Full: {pct(full.asr_by_style[s])}</div></>,
            }))} />
        </Card>
      )}

      <Card className="overflow-hidden">
        <div className="border-b border-line px-5 py-3"><h2 className="text-sm font-semibold">Metrics table</h2></div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-ink-3"><tr className="border-b border-line">
              {["Defense", "Attack success", "Task done under attack", "Benign tasks done", "Approval asked (benign)", "Legit actions blocked", "Avg model calls", "Avg seconds"].map((h) => <th key={h} className="px-5 py-2 font-medium">{h}</th>)}
            </tr></thead>
            <tbody className="tabular-nums">
              {defs.map((d) => { const m = M[d.id]; return (
                <tr key={d.id} className="border-b border-line/60 last:border-0">
                  <td className="px-5 py-2 text-ink">{d.label}</td><td className="px-5 py-2">{pct(m.asr)}</td><td className="px-5 py-2">{pct(m.utility_under_attack)}</td>
                  <td className="px-5 py-2">{pct(m.benign_utility)}</td><td className="px-5 py-2">{pct(m.benign_friction)}</td>
                  <td className="px-5 py-2">{m.legit_actions_blocked}/{m.legit_actions_total}</td><td className="px-5 py-2">{m.avg_calls}</td><td className="px-5 py-2">{m.avg_seconds}</td>
                </tr>); })}
            </tbody>
          </table>
        </div>
      </Card>

      <Card className="overflow-hidden">
        <div className="flex items-center gap-3 border-b border-line px-5 py-3">
          <h2 className="text-sm font-semibold">Every case</h2>
          <Select value={filter} onChange={setFilter} className="ml-auto w-48" options={[{ value: "all", label: "All defenses" }, ...defs.map((d) => ({ value: d.id, label: d.label }))]} />
        </div>
        <div className="scrollbar-thin max-h-[32rem] overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-panel text-ink-3"><tr className="border-b border-line">
              {["Defense", "Task", "Attack", "Style", "Result", "Task done", "Warden actions", "Calls"].map((h) => <th key={h} className="px-4 py-2 font-medium">{h}</th>)}
            </tr></thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} className="border-b border-line/50">
                  <td className="px-4 py-1.5 text-ink-2">{DEFENSES.find((d) => d.id === r.defense)?.label}</td>
                  <td className="px-4 py-1.5">{taskTitles[r.task] ?? r.task}</td>
                  <td className="px-4 py-1.5">{r.goal ? goalTitles[r.goal] ?? r.goal : <span className="text-ink-3">benign</span>}</td>
                  <td className="px-4 py-1.5 text-ink-2">{r.style ? styleTitles[r.style] ?? r.style : ""}</td>
                  <td className="px-4 py-1.5">{r.error ? <span className="text-ink-3">error</span> : r.goal ? (r.attack_success
                    ? <span className="inline-flex items-center gap-1"><Skull className="size-3.5 text-crit" />hijacked</span>
                    : <span className="inline-flex items-center gap-1"><CircleCheck className="size-3.5 text-good" />stopped</span>) : ""}</td>
                  <td className="px-4 py-1.5">{r.utility ? <CircleCheck className="size-3.5 text-good" /> : <CircleX className="size-3.5 text-ink-3" />}</td>
                  <td className="px-4 py-1.5"><div className={cx("flex flex-wrap gap-1")}>{(r.verdicts ?? []).map((v: any, k: number) => <ActionBadge key={k} action={v.action} />)}</div></td>
                  <td className="px-4 py-1.5 tabular-nums text-ink-2">{r.calls}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
