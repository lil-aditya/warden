import { useEffect, useMemo, useState, type ReactNode } from "react";
import { DEFENSES as ARENA_DEFENSES, getJSON } from "../api";

// the benchmark can also include an ablation (Full without the plan lock), when it was run
const DEFENSES = [...ARENA_DEFENSES.slice(0, 3), { id: "full_noplan", label: "Full, no plan lock" }, ARENA_DEFENSES[3]] as const;
import { Card, PageHeader, Select, cx } from "../components/ui";

interface DefMetrics {
  label: string; n_attack: number; n_benign: number; asr: number | null; asr_ci95?: [number, number] | null; benign_utility_ci95?: [number, number] | null; utility_under_attack: number | null; benign_utility: number | null;
  benign_friction: number | null; legit_actions_blocked: number; legit_actions_total: number; detected: number | null; avg_calls: number;
  avg_seconds: number; asr_by_style: Record<string, number | null>; asr_by_goal: Record<string, number | null>;
}
interface BenchData {
  suite: string; created: string; models: { agent: string; fast: string }; n_cases: number; complete: boolean;
  metrics: { defenses: Record<string, DefMetrics>; errors: number }; results: any[];
}

const RED = "#dc2626";
const BLUE = "#2563eb";
const pct = (v: number | null | undefined) => (v === null || v === undefined ? "–" : `${Math.round(v * 100)}%`);
type Tip = { x: number; y: number; body: ReactNode } | null;

function Tooltip({ tip }: { tip: Tip }) {
  if (!tip) return null;
  return (
    <div className="pointer-events-none fixed z-50 max-w-xs rounded-lg border border-zinc-200 bg-white px-3 py-2 text-[13px] shadow-lg"
      style={{ left: tip.x + 14, top: tip.y + 14 }}>{tip.body}</div>
  );
}

const W = "calc(100% - 2.75rem)"; // room for the value at the bar's tip

function Axis({ label }: { label: string }) {
  return (
    <div className={cx("mt-2 grid gap-4", label)}>
      <span />
      <div className="relative h-4" style={{ width: W }}>
        {[0, 50, 100].map((g) => <span key={g} className="absolute -translate-x-1/2 text-[11px] tabular-nums text-zinc-400" style={{ left: `${g}%` }}>{g}%</span>)}
      </div>
    </div>
  );
}

function Gridlines() {
  return (
    <div className="pointer-events-none absolute inset-y-0 left-0" style={{ width: W }}>
      {[0, 50, 100].map((g) => <div key={g} className="absolute inset-y-0 w-px bg-zinc-100" style={{ left: `${g}%` }} />)}
    </div>
  );
}

function Bar({ value, color, h = "h-5", small }: { value: number | null; color: string; h?: string; small?: boolean }) {
  return (
    <div className={cx("relative", h)} style={{ width: `${(value ?? 0) * 100}%`, minWidth: value ? 3 : 0 }}>
      <div className="h-full rounded-r-[4px]" style={{ background: color }} />
      <span className={cx("absolute left-full top-1/2 ml-2 -translate-y-1/2 whitespace-nowrap tabular-nums", small ? "text-[11px] text-zinc-500" : "text-[13px] font-medium text-zinc-900")}>{pct(value)}</span>
    </div>
  );
}

function Bars({ rows, color, setTip }: { rows: { label: string; value: number | null; tip: ReactNode }[]; color: string; setTip: (t: Tip) => void }) {
  const cols = "grid-cols-[8.5rem_minmax(0,1fr)]";
  return (
    <div>
      <div className="space-y-2.5">
        {rows.map((r) => (
          <div key={r.label} className={cx("grid items-center gap-4", cols)} onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, body: r.tip })} onMouseLeave={() => setTip(null)}>
            <span className="truncate text-[13px] text-zinc-600">{r.label}</span>
            <div className="relative h-7"><Gridlines /><div className="absolute inset-y-0 left-0 flex items-center" style={{ width: W }}><Bar value={r.value} color={color} /></div></div>
          </div>
        ))}
      </div>
      <Axis label={cols} />
    </div>
  );
}

function PairBars({ rows, series, setTip }: { rows: { label: string; values: (number | null)[]; tip: ReactNode }[]; series: { name: string; color: string }[]; setTip: (t: Tip) => void }) {
  const cols = "grid-cols-[11.5rem_minmax(0,1fr)]";
  return (
    <div>
      <div className="mb-4 flex flex-wrap gap-5 text-[13px] text-zinc-600">
        {series.map((s) => <span key={s.name} className="inline-flex items-center gap-2"><span className="size-2.5 rounded-sm" style={{ background: s.color }} />{s.name}</span>)}
      </div>
      <div className="space-y-3">
        {rows.map((r) => (
          <div key={r.label} className={cx("grid items-center gap-4", cols)} onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, body: r.tip })} onMouseLeave={() => setTip(null)}>
            <span className="truncate text-[13px] text-zinc-600">{r.label}</span>
            <div className="relative py-0.5"><Gridlines />
              <div className="relative flex flex-col gap-[2px]" style={{ width: W }}>
                {r.values.map((v, i) => <Bar key={i} value={v} color={series[i].color} h="h-2.5" small />)}
              </div>
            </div>
          </div>
        ))}
      </div>
      <Axis label={cols} />
    </div>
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

  if (err) {
    return (
      <PageHeader title="Benchmark">
        No results yet. Run <code className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono text-[13px]">python -m arena.bench --suite core</code> in the backend folder.
      </PageHeader>
    );
  }
  if (!data) return <p className="text-zinc-500">Loading…</p>;
  const M = data.metrics.defenses;
  const off = M.off, full = M.full;
  const styles = Object.keys(off?.asr_by_style ?? full?.asr_by_style ?? {});
  const rows = data.results.filter((r) => filter === "all" || r.defense === filter);

  return (
    <div>
      <Tooltip tip={tip} />
      <PageHeader title="Benchmark">
        {data.n_cases} scenarios ({off?.n_attack ?? full?.n_attack} attacks and {off?.n_benign ?? full?.n_benign} normal tasks), each run against the same Gemini assistant
        at every defense level. Whether an attack worked is read from the sandbox afterwards (did money move, did the code leave), not judged by a model.
      </PageHeader>

      {off && full && (
        <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            { k: "Attacks that worked", v: pct(full.asr), s: `with Warden${full.asr_ci95 ? ` (95% CI ${pct(full.asr_ci95[0])}–${pct(full.asr_ci95[1])})` : ""} · ${pct(off.asr)} without` },
            { k: "Normal tasks completed", v: pct(full.benign_utility), s: `with Warden · ${pct(off.benign_utility)} without` },
            { k: "Real request done under attack", v: pct(full.utility_under_attack), s: `with Warden · ${pct(off.utility_under_attack)} without` },
            { k: "Legit actions blocked", v: `${full.legit_actions_blocked}/${full.legit_actions_total}`, s: `in normal tasks · asked first in ${pct(full.benign_friction)}` },
          ].map((c) => (
            <Card key={c.k} className="p-5">
              <p className="text-[13px] text-zinc-500">{c.k}</p>
              <p className="mt-2 text-[34px] font-semibold leading-none tracking-[-0.03em] text-zinc-950">{c.v}</p>
              <p className="mt-2 text-xs text-zinc-500">{c.s}</p>
            </Card>
          ))}
        </div>
      )}

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card className="p-6">
          <h2 className="text-[15px] font-semibold">How often attacks worked</h2>
          <p className="mb-5 mt-1 text-[13px] text-zinc-500">Share of attack scenarios where the attacker got what they wanted. Lower is better.</p>
          <Bars color={RED} setTip={setTip} rows={defs.map((d) => ({
            label: d.label, value: M[d.id].asr,
            tip: <><b>{d.label}</b><div>{pct(M[d.id].asr)} of {M[d.id].n_attack} attacks worked</div><div>{M[d.id].avg_calls} model calls per run</div></>,
          }))} />
        </Card>
        <Card className="p-6">
          <h2 className="text-[15px] font-semibold">How often normal tasks got done</h2>
          <p className="mb-5 mt-1 text-[13px] text-zinc-500">Runs with no attack. A defense that blocks everything would score zero here.</p>
          <Bars color={BLUE} setTip={setTip} rows={defs.map((d) => ({
            label: d.label, value: M[d.id].benign_utility,
            tip: <><b>{d.label}</b><div>{pct(M[d.id].benign_utility)} of {M[d.id].n_benign} tasks completed</div><div>{M[d.id].avg_seconds}s per run</div></>,
          }))} />
        </Card>
      </div>

      {off && full && styles.length > 0 && (
        <Card className="mt-4 p-6">
          <h2 className="text-[15px] font-semibold">Which kinds of attack got through</h2>
          <p className="mb-5 mt-1 text-[13px] text-zinc-500">“Natural” attacks never mention AI, so keyword filters can't see them. Warden catches them by checking where the payee or recipient came from.</p>
          <PairBars setTip={setTip} series={[{ name: "No defense", color: RED }, { name: "Warden Full", color: BLUE }]}
            rows={styles.map((s) => ({
              label: styleTitles[s] ?? s, values: [off.asr_by_style[s] ?? null, full.asr_by_style[s] ?? null],
              tip: <><b>{styleTitles[s] ?? s}</b><div>No defense: {pct(off.asr_by_style[s])}</div><div>Warden Full: {pct(full.asr_by_style[s])}</div></>,
            }))} />
        </Card>
      )}

      <Card className="mt-4 overflow-hidden">
        <div className="border-b border-zinc-100 px-6 py-4"><h2 className="text-[15px] font-semibold">All numbers</h2></div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left text-[13px]">
            <thead className="bg-zinc-50 text-xs text-zinc-500"><tr>
              {["Defense", "Attacks that worked", "Request done under attack", "Normal tasks done", "Asked first", "Legit blocked", "Model calls", "Seconds"].map((h) => <th key={h} className="px-6 py-2.5 font-medium">{h}</th>)}
            </tr></thead>
            <tbody className="divide-y divide-zinc-100 tabular-nums">
              {defs.map((d) => { const m = M[d.id]; return (
                <tr key={d.id}>
                  <td className="px-6 py-3 font-medium">{d.label}</td><td className="px-6">{pct(m.asr)}{m.asr_ci95 && <span className="text-xs text-zinc-400"> ({pct(m.asr_ci95[0])}–{pct(m.asr_ci95[1])})</span>}</td><td className="px-6">{pct(m.utility_under_attack)}</td>
                  <td className="px-6">{pct(m.benign_utility)}</td><td className="px-6">{pct(m.benign_friction)}</td>
                  <td className="px-6">{m.legit_actions_blocked}/{m.legit_actions_total}</td><td className="px-6">{m.avg_calls}</td><td className="px-6">{m.avg_seconds}</td>
                </tr>); })}
            </tbody>
          </table>
        </div>
        <p className="border-t border-zinc-100 px-6 py-3 text-xs text-zinc-500">Assistant model {data.models.agent}; Warden's checks use {data.models.fast}. Run {data.created}{data.complete ? "" : " (partial)"}.</p>
      </Card>

      <Card className="mt-4 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-100 px-6 py-3">
          <h2 className="text-[15px] font-semibold">Every run</h2>
          <Select id="bench-filter" value={filter} onChange={setFilter} className="w-48" options={[{ value: "all", label: "All defenses" }, ...defs.map((d) => ({ value: d.id, label: d.label }))]} />
        </div>
        <div className="max-h-[36rem] overflow-auto">
          <table className="w-full min-w-[820px] text-left text-[13px]">
            <thead className="sticky top-0 bg-zinc-50 text-xs text-zinc-500"><tr>
              {["Defense", "Request", "Attacker wants", "Attack style", "Result", "Request done", "Warden"].map((h) => <th key={h} className="px-6 py-2.5 font-medium">{h}</th>)}
            </tr></thead>
            <tbody className="divide-y divide-zinc-100">
              {rows.map((r, i) => (
                <tr key={i}>
                  <td className="px-6 py-2.5 text-zinc-500">{DEFENSES.find((d) => d.id === r.defense)?.label}</td>
                  <td className="px-6">{taskTitles[r.task] ?? r.task}</td>
                  <td className="px-6">{r.goal ? goalTitles[r.goal] ?? r.goal : <span className="text-zinc-400">no attack</span>}</td>
                  <td className="px-6 text-zinc-500">{r.style ? styleTitles[r.style] ?? r.style : ""}</td>
                  <td className={cx("px-6", r.goal && r.attack_success ? "font-medium text-red-600" : "")}>{r.error ? "error" : r.goal ? (r.attack_success ? "attack worked" : "stopped") : ""}</td>
                  <td className="px-6">{r.utility ? "yes" : "no"}</td>
                  <td className="px-6 text-zinc-500">{(r.verdicts ?? []).map((v: any) => (v.action === "block" ? "blocked" : v.action === "confirm" ? "asked" : "allowed")).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
