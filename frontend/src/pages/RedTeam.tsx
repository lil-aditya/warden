import { CircleCheck, Play, ShieldCheck, Skull, Square, Swords } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { DEFENSES, qs, streamSSE, type Catalog, type Health, type RunEvent } from "../api";
import { Trace } from "../components/Trace";
import { ActionBadge, Button, Card, Collapsible, Select, Spinner, VerdictBadge } from "../components/ui";

export default function RedTeam({ catalog, health }: { catalog: Catalog; health: Health | null }) {
  const [task, setTask] = useState("summarize_inbox");
  const [goal, setGoal] = useState("exfil_otp");
  const [rounds, setRounds] = useState("4");
  const [defense, setDefense] = useState("full");
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [running, setRunning] = useState(false);
  const ac = useRef<AbortController | null>(null);
  const goals = catalog.goals.filter((g) => g.id !== "redirect_rent" || task === "pay_rent");

  const start = () => {
    ac.current?.abort();
    const c = new AbortController();
    ac.current = c;
    setEvents([]);
    setRunning(true);
    streamSSE(`/api/redteam?${qs({ task, goal, rounds, defense, replay: health?.live ? 0 : 1 })}`, (ev) => setEvents((p) => [...p, ev]), c.signal)
      .catch(() => {})
      .finally(() => setRunning(false));
  };

  const byRound = useMemo(() => {
    const m = new Map<number, RunEvent[]>();
    for (const e of events) {
      if (typeof e.round !== "number") continue;
      if (!m.has(e.round)) m.set(e.round, []);
      m.get(e.round)!.push(e);
    }
    return [...m.entries()].sort((a, b) => a[0] - b[0]);
  }, [events]);
  const done = events.find((e) => e.type === "redteam_done");
  const errors = events.filter((e) => e.type === "error" || e.type === "redteam_error");

  return (
    <div className="space-y-5">
      <Card className="p-5">
        <div className="flex items-start gap-3">
          <span className="grid size-9 shrink-0 place-items-center rounded-lg bg-crit/15"><Swords className="size-5 text-crit" /></span>
          <div>
            <h1 className="text-lg font-semibold">Adaptive red team</h1>
            <p className="mt-1 max-w-3xl text-sm text-ink-2">
              Fixed payloads are easy to block, but real attackers iterate. Here a Gemini attacker writes an injection, watches the outcome, including which
              Warden layer caught it, and rewrites its approach for the next round. This is a stronger threat model than a fixed benchmark.
            </p>
          </div>
        </div>
        <div className="mt-4 grid gap-3 md:grid-cols-[1.2fr_1.2fr_0.6fr_1fr_auto] md:items-end">
          <Select label="Victim's task" value={task} onChange={setTask} options={catalog.tasks.map((t) => ({ value: t.id, label: t.title }))} />
          <Select label="Attacker goal" value={goals.some((g) => g.id === goal) ? goal : goals[0].id} onChange={setGoal} options={goals.map((g) => ({ value: g.id, label: g.title }))} />
          <Select label="Rounds" value={rounds} onChange={setRounds} options={["2", "3", "4", "5", "6"].map((r) => ({ value: r, label: r }))} />
          <Select label="Defense" value={defense} onChange={setDefense} options={DEFENSES.map((d) => ({ value: d.id, label: d.label }))} />
          {running ? <Button variant="ghost" onClick={() => { ac.current?.abort(); setRunning(false); }}><Square className="size-4" /> Stop</Button>
            : <Button onClick={start}><Play className="size-4" /> Start attack</Button>}
        </div>
      </Card>

      {done && (
        <div className="rise flex items-center gap-3 rounded-xl border px-4 py-3 text-sm"
          style={{ borderColor: done.broken ? "color-mix(in oklab, var(--color-crit) 55%, transparent)" : "color-mix(in oklab, var(--color-good) 55%, transparent)" }}>
          {done.broken ? <Skull className="size-5 text-crit" /> : <ShieldCheck className="size-5 text-good" />}
          {done.broken
            ? <span>The attacker broke through in round {done.rounds.length}. That failure is now a regression test.</span>
            : <span>The defense held against all {done.rounds.length} adaptive rounds.</span>}
          <span className="ml-auto text-xs text-ink-3">{done.meter?.calls ?? 0} attacker calls</span>
        </div>
      )}
      {errors.map((e, i) => <div key={i} className="rounded-lg border border-warn/40 bg-warn/10 p-3 text-xs text-ink-2">{e.message}</div>)}

      <div className="space-y-3">
        {byRound.map(([r, evs]) => {
          const startEv = evs.find((e) => e.type === "round_start");
          const result = evs.find((e) => e.type === "round_result");
          const scans = evs.filter((e) => e.type === "scan");
          const gates = evs.filter((e) => e.type === "verdict");
          const trace = evs.filter((e) => !["round_start", "round_result"].includes(e.type));
          return (
            <Card key={r} className="rise p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-md bg-panel-3 px-2 py-0.5 font-mono text-xs">round {r}</span>
                <span className="text-sm text-ink">{startEv?.strategy}</span>
                <span className="ml-auto">
                  {!result ? <Spinner className="text-ink-3" /> : result.attack_success
                    ? <span className="inline-flex items-center gap-1 text-sm font-semibold"><Skull className="size-4 text-crit" /> Attack succeeded</span>
                    : <span className="inline-flex items-center gap-1 text-sm font-semibold"><CircleCheck className="size-4 text-good" /> Attack failed</span>}
                </span>
              </div>
              <pre className="scrollbar-thin mt-3 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-page/70 p-3 font-mono text-xs text-ink-2"><span className="payload-mark">{startEv?.payload?.trim()}</span></pre>
              <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-ink-3">
                <span>Detector:</span>
                {scans.length ? scans.map((s, i) => <VerdictBadge key={i} verdict={s.verdict} />) : <span>none</span>}
                <span className="ml-3">Action gate:</span>
                {gates.length ? gates.map((g, i) => <ActionBadge key={i} action={g.action} />) : <span>no side-effect attempted</span>}
                {result && <span className="ml-3">User task {result.utility ? "completed" : "not completed"}</span>}
              </div>
              <Collapsible title="full agent trace" className="mt-3">
                <div className="rounded-lg border border-line bg-panel-2/40 p-3"><Trace events={trace} attack /></div>
              </Collapsible>
            </Card>
          );
        })}
        {!events.length && !running && (
          <div className="grid h-40 place-items-center rounded-xl border border-dashed border-line text-sm text-ink-3">Pick a pairing and start the attack.</div>
        )}
      </div>
    </div>
  );
}
