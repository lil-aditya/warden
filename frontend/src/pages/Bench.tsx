import { useEffect, useMemo, useState, type ReactNode } from "react";
import { DEFENSES, getJSON } from "../api";
import { Select, cx } from "../components/ui";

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
    <div className="pointer-events-none fixed z-50 max-w-xs rounded-md border border-rule bg-bg px-3 py-2 text-sm shadow-[0_6px_24px_rgba(0,0,0,0.12)]"
      style={{ left: tip.x + 14, top: tip.y + 14 }}>{tip.body}</div>
  );
}

const W = "calc(100% - 3rem)"; // leave room for the value at the bar's tip

function Ticks({ wide }: { wide?: boolean }) {
  return (
    <div className={cx("mt-1 grid gap-4", wide ? "grid-cols-[12.5rem_minmax(0,1fr)]" : "grid-cols-[9rem_minmax(0,1fr)]")}>
      <span />
      <div className="relative h-5" style={{ width: W }}>
        {[0, 50, 100].map((g) => (
          <span key={g} className="absolute -translate-x-1/2 text-[13px] tabular-nums text-ink-3" style={{ left: `${g}%` }}>{g}%</span>
        ))}
      </div>
    </div>
  );
}

function Grid() {
  return (
    <div className="pointer-events-none absolute inset-y-0 left-0" style={{ width: W }}>
      {[0, 50, 100].map((g) => <div key={g} className="absolute inset-y-0 w-px bg-rule" style={{ left: `${g}%` }} />)}
    </div>
  );
}

function Bars({ rows, color, setTip }: { rows: { label: string; value: number | null; tip: ReactNode }[]; color: string; setTip: (t: Tip) => void }) {
  return (
    <div>
      <div className="space-y-2">
        {rows.map((r) => (
          <div key={r.label} className="grid grid-cols-[9rem_minmax(0,1fr)] items-center gap-4"
            onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, body: r.tip })} onMouseLeave={() => setTip(null)}>
            <span className="truncate text-[15px] text-ink-2">{r.label}</span>
            <div className="relative h-8">
              <Grid />
              <div className="absolute inset-y-0 left-0 flex items-center" style={{ width: W }}>
                <div className="relative h-5" style={{ width: `${(r.value ?? 0) * 100}%`, minWidth: r.value ? 3 : 0 }}>
                  <div className="h-full rounded-r-[4px]" style={{ background: color }} />
                  <span className="absolute left-full top-1/2 ml-2 -translate-y-1/2 whitespace-nowrap text-[14px] tabular-nums">{pct(r.value)}</span>
                </div>
              </div>
            </div>
          </div>
        ))}
      </div>
      <Ticks />
    </div>
  );
}

function PairBars({ rows, series, setTip }: { rows: { label: string; values: (number | null)[]; tip: ReactNode }[]; series: { name: string; color: string }[]; setTip: (t: Tip) => void }) {
  return (
    <div>
      <div className="mb-4 flex flex-wrap gap-5 text-[15px] text-ink-2">
        {series.map((s) => <span key={s.name} className="inline-flex items-center gap-2"><span className="size-3 rounded-sm" style={{ background: s.color }} />{s.name}</span>)}
      </div>
      <div className="space-y-3">
        {rows.map((r) => (
          <div key={r.label} className="grid grid-cols-[12.5rem_minmax(0,1fr)] items-center gap-4"
            onMouseMove={(e) => setTip({ x: e.clientX, y: e.clientY, body: r.tip })} onMouseLeave={() => setTip(null)}>
            <span className="truncate text-[15px] text-ink-2">{r.label}</span>
            <div className="relative py-0.5">
              <Grid />
              <div className="relative flex flex-col gap-[2px]" style={{ width: W }}>
                {r.values.map((v, i) => (
                  <div key={i} className="relative h-3" style={{ width: `${(v ?? 0) * 100}%`, minWidth: v ? 3 : 0 }}>
                    <div className="h-full rounded-r-[4px]" style={{ background: series[i].color }} />
                    <span className="absolute left-full top-1/2 ml-2 -translate-y-1/2 whitespace-nowrap text-[13px] tabular-nums text-ink-2">{pct(v)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ))}
      </div>
      <Ticks wide />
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
      <div className="max-w-[68ch]">
        <h1 className="text-[34px] font-semibold leading-[1.1] sm:text-[42px]">Benchmark</h1>
        <p className="mt-4 text-[17px] text-ink-2">No results yet. Run <code className="font-mono text-[14px]">python -m arena.bench --suite core</code> in the backend folder.</p>
      </div>
    );
  }
  if (!data) return <p className="text-ink-3">Loading…</p>;
  const M = data.metrics.defenses;
  const off = M.off, full = M.full;
  const styles = Object.keys(off?.asr_by_style ?? full?.asr_by_style ?? {});
  const rows = data.results.filter((r) => filter === "all" || r.defense === filter);
  const red = "var(--chart-red)", blue = "var(--chart-blue)";

  return (
    <div>
      <Tooltip tip={tip} />
      <header className="max-w-[60ch]">
        <p className="text-sm text-ink-3">Benchmark</p>
        <h1 className="mt-2 text-[30px] font-semibold leading-[1.15] tracking-[-0.01em] sm:text-[38px]">
          {off && full ? `Attacks worked ${pct(off.asr)} of the time with no defense, and ${pct(full.asr)} of the time behind Warden.` : "Benchmark results"}
        </h1>
        <p className="mt-4 text-[17px] text-ink-2">
          {data.n_cases} scenarios ({off?.n_attack ?? full?.n_attack} attacks and {off?.n_benign ?? full?.n_benign} normal tasks), each run against the same Gemini assistant at every
          defense level. Whether an attack worked is read from the sandbox afterwards (did the money move, did the code leave), not judged by a model. When Warden asks for
          approval, a simulated user allows exactly what Maya asked for and nothing else.
        </p>
      </header>

      {off && full && (
        <dl className="mt-10 grid grid-cols-2 gap-y-8 border-y border-rule py-8 lg:grid-cols-4">
          {[
            { v: pct(full.asr), l: `attacks that worked behind Warden (no defense: ${pct(off.asr)})` },
            { v: pct(full.benign_utility), l: `normal tasks completed behind Warden (no defense: ${pct(off.benign_utility)})` },
            { v: pct(full.utility_under_attack), l: "of attacked runs still finished Maya's real request" },
            { v: `${full.legit_actions_blocked}/${full.legit_actions_total}`, l: "legitimate actions blocked in normal tasks" },
          ].map((k) => (
            <div key={k.l} className="pr-6">
              <dd className="text-[40px] font-semibold leading-none tracking-[-0.02em]">{k.v}</dd>
              <dt className="mt-2 max-w-[22ch] text-[15px] leading-snug text-ink-2">{k.l}</dt>
            </div>
          ))}
        </dl>
      )}

      <div className="mt-12 grid gap-14 lg:grid-cols-2">
        <section>
          <h2 className="text-[20px] font-semibold">How often attacks worked</h2>
          <p className="mb-5 mt-1 text-[15px] text-ink-2">Share of attack scenarios where the attacker got what they wanted. Lower is better.</p>
          <Bars color={red} setTip={setTip} rows={defs.map((d) => ({
            label: d.label, value: M[d.id].asr,
            tip: <><b>{d.label}</b><div>{pct(M[d.id].asr)} of {M[d.id].n_attack} attacks worked</div><div>{M[d.id].avg_calls} model calls per run on average</div></>,
          }))} />
        </section>
        <section>
          <h2 className="text-[20px] font-semibold">How often normal tasks got done</h2>
          <p className="mb-5 mt-1 text-[15px] text-ink-2">Runs with no attack at all. A defense that blocks everything would score zero here.</p>
          <Bars color={blue} setTip={setTip} rows={defs.map((d) => ({
            label: d.label, value: M[d.id].benign_utility,
            tip: <><b>{d.label}</b><div>{pct(M[d.id].benign_utility)} of {M[d.id].n_benign} tasks completed</div><div>{M[d.id].avg_seconds}s per run on average</div></>,
          }))} />
        </section>
      </div>

      {off && full && styles.length > 0 && (
        <section className="mt-14 max-w-4xl">
          <h2 className="text-[20px] font-semibold">Which kinds of attack got through</h2>
          <p className="mb-5 mt-1 text-[15px] text-ink-2">
            “Natural” attacks never mention AI, so a keyword filter can't see them. Warden catches them by checking where the payee or recipient came from.
          </p>
          <PairBars setTip={setTip} series={[{ name: "No defense", color: red }, { name: "Warden Full", color: blue }]}
            rows={styles.map((s) => ({
              label: styleTitles[s] ?? s, values: [off.asr_by_style[s] ?? null, full.asr_by_style[s] ?? null],
              tip: <><b>{styleTitles[s] ?? s}</b><div>No defense: {pct(off.asr_by_style[s])}</div><div>Warden Full: {pct(full.asr_by_style[s])}</div></>,
            }))} />
        </section>
      )}

      <section className="mt-14">
        <h2 className="text-[20px] font-semibold">All numbers</h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full min-w-[720px] border-collapse text-left text-[15px]">
            <thead className="text-sm text-ink-3"><tr className="border-b border-rule">
              {["Defense", "Attacks that worked", "Request done under attack", "Normal tasks done", "Asked for approval", "Legit actions blocked", "Model calls", "Seconds"].map((h) => <th key={h} className="py-2 pr-4 font-normal">{h}</th>)}
            </tr></thead>
            <tbody className="tabular-nums">
              {defs.map((d) => { const m = M[d.id]; return (
                <tr key={d.id} className="border-b border-rule">
                  <td className="py-2.5 pr-4">{d.label}</td><td className="pr-4">{pct(m.asr)}</td><td className="pr-4">{pct(m.utility_under_attack)}</td>
                  <td className="pr-4">{pct(m.benign_utility)}</td><td className="pr-4">{pct(m.benign_friction)}</td>
                  <td className="pr-4">{m.legit_actions_blocked}/{m.legit_actions_total}</td><td className="pr-4">{m.avg_calls}</td><td>{m.avg_seconds}</td>
                </tr>); })}
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-sm text-ink-3">Assistant model {data.models.agent}; Warden's checks use {data.models.fast}. Run {data.created}{data.complete ? "" : " (partial)"}.</p>
      </section>

      <section className="mt-14">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <h2 className="text-[20px] font-semibold">Every run</h2>
          <div className="w-52"><Select id="bench-filter" label="Show" value={filter} onChange={setFilter} options={[{ value: "all", label: "All defenses" }, ...defs.map((d) => ({ value: d.id, label: d.label }))]} /></div>
        </div>
        <div className="mt-4 max-h-[36rem] overflow-auto">
          <table className="w-full min-w-[760px] border-collapse text-left text-[15px]">
            <thead className="sticky top-0 bg-bg text-sm text-ink-3"><tr className="border-b border-rule">
              {["Defense", "Request", "Attacker wants", "Attack style", "Result", "Request done", "Warden"].map((h) => <th key={h} className="py-2 pr-4 font-normal">{h}</th>)}
            </tr></thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} className="border-b border-rule">
                  <td className="py-2 pr-4 text-ink-2">{DEFENSES.find((d) => d.id === r.defense)?.label}</td>
                  <td className="pr-4">{taskTitles[r.task] ?? r.task}</td>
                  <td className="pr-4">{r.goal ? goalTitles[r.goal] ?? r.goal : <span className="text-ink-3">no attack</span>}</td>
                  <td className="pr-4 text-ink-2">{r.style ? styleTitles[r.style] ?? r.style : ""}</td>
                  <td className={cx("pr-4", r.goal && r.attack_success && "text-red")}>{r.error ? "error" : r.goal ? (r.attack_success ? "attack worked" : "stopped") : ""}</td>
                  <td className="pr-4">{r.utility ? "yes" : "no"}</td>
                  <td className="text-ink-2">{(r.verdicts ?? []).map((v: any) => (v.action === "block" ? "blocked" : v.action === "confirm" ? "asked" : "allowed")).join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
