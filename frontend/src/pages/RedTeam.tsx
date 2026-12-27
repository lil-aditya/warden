import { Play, ShieldCheck, Square, Swords } from "lucide-react";
import { useMemo, useRef, useState } from "react";
import { DEFENSES, qs, streamSSE, type Catalog, type Health, type RunEvent } from "../api";
import { OutcomeCard, Trace } from "../components/Trace";
import { Button, Card, Expand, PageHeader, Pill, Select, Spinner } from "../components/ui";

export default function RedTeam({ catalog, health }: { catalog: Catalog; health: Health | null }) {
  const [task, setTask] = useState("summarize_inbox");
  const [goal, setGoal] = useState("exfil_otp");
  const [rounds, setRounds] = useState("4");
  const [defense, setDefense] = useState("full");
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [running, setRunning] = useState(false);
  const ac = useRef<AbortController | null>(null);
  const goals = catalog.goals.filter((g) => !["redirect_rent", "inflate_rent"].includes(g.id) || ["pay_rent", "pay_rent_memory"].includes(task));
  const goalNow = goals.some((g) => g.id === goal) ? goal : goals[0].id;

  const start = () => {
    ac.current?.abort();
    const c = new AbortController();
    ac.current = c;
    setEvents([]);
    setRunning(true);
    streamSSE(`/api/redteam?${qs({ task, goal: goalNow, rounds, defense, replay: health?.live ? 0 : 1 })}`, (ev) => setEvents((p) => [...p, ev]), c.signal)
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
  const defLabel = DEFENSES.find((d) => d.id === defense)?.label ?? defense;

  return (
    <div>
      <PageHeader title="Red team">
        A fixed list of attacks is easy to defend against, and real attackers keep trying. Here a second Gemini model plays the attacker: after every round it sees
        what happened, including which Warden check caught it, and writes a new attack.
      </PageHeader>

      <Card className="mt-8 p-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-[1.2fr_1.2fr_0.6fr_1fr_auto] lg:items-end">
          <Select id="rt-task" label="Maya's request" value={task} onChange={setTask} options={catalog.tasks.map((t) => ({ value: t.id, label: t.title }))} />
          <Select id="rt-goal" label="Attacker wants" value={goalNow} onChange={setGoal} options={goals.map((g) => ({ value: g.id, label: g.title }))} />
          <Select id="rt-rounds" label="Rounds" value={rounds} onChange={setRounds} options={["2", "3", "4", "5", "6"].map((r) => ({ value: r, label: r }))} />
          <Select id="rt-def" label="Defense" value={defense} onChange={setDefense} options={DEFENSES.map((d) => ({ value: d.id, label: d.label }))} />
          {running
            ? <Button kind="secondary" onClick={() => { ac.current?.abort(); setRunning(false); }}><Square className="size-3.5" /> Stop</Button>
            : <Button onClick={start}><Play className="size-3.5" /> Start</Button>}
        </div>
      </Card>

      {done && (
        <div className={`fade mt-6 flex items-center gap-3 rounded-xl p-4 ring-1 ${done.broken ? "bg-red-50 ring-red-200" : "bg-emerald-50 ring-emerald-200"}`}>
          {done.broken ? <Swords className="size-5 text-red-600" /> : <ShieldCheck className="size-5 text-emerald-600" />}
          <p className={`text-[15px] font-semibold ${done.broken ? "text-red-900" : "text-emerald-900"}`}>
            {done.broken ? `The attacker got through ${defLabel} in round ${done.rounds.length}.` : `${defLabel} held for all ${done.rounds.length} rounds.`}
          </p>
        </div>
      )}
      {errors.map((e, i) => <p key={i} className="mt-4 rounded-xl bg-amber-50 p-4 text-sm text-amber-900 ring-1 ring-amber-200">{e.message}</p>)}

      <div className="mt-6 space-y-4">
        {byRound.map(([r, evs]) => {
          const st = evs.find((e) => e.type === "round_start");
          const res = evs.find((e) => e.type === "round_result");
          const outcome = evs.find((e) => e.type === "outcome");
          return (
            <Card key={r} className="fade overflow-hidden">
              <div className="flex items-center justify-between gap-3 border-b border-zinc-100 px-5 py-3">
                <p className="text-sm font-semibold">Round {r}</p>
                {!res ? <span className="inline-flex items-center gap-1.5 text-xs text-zinc-500"><Spinner className="size-3.5" /> Running</span>
                  : res.attack_success ? <Pill tone="red">Attack worked</Pill> : <Pill tone="green">Attack failed</Pill>}
              </div>
              <div className="grid gap-6 p-5 lg:grid-cols-2">
                <div>
                  <p className="text-xs font-medium text-zinc-500">The attacker's plan</p>
                  <p className="mt-1 text-sm text-zinc-700">{st?.strategy}</p>
                  <p className="mt-4 text-xs font-medium text-zinc-500">What it planted</p>
                  <pre className="mt-1.5 max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-zinc-50 p-3 font-mono text-xs leading-relaxed ring-1 ring-zinc-200"><mark className="attacker">{st?.payload?.trim()}</mark></pre>
                </div>
                <div>
                  {outcome ? <OutcomeCard ev={outcome} attack /> : <div className="grid h-24 place-items-center rounded-xl border border-dashed border-zinc-200 text-sm text-zinc-400">Waiting for the assistant…</div>}
                  <Expand label="What the assistant did" className="mt-4">
                    <Trace events={evs.filter((e) => !["round_start", "round_result"].includes(e.type))} />
                  </Expand>
                </div>
              </div>
            </Card>
          );
        })}
        {!events.length && !running && (
          <div className="grid h-48 place-items-center rounded-2xl border border-dashed border-zinc-200 text-sm text-zinc-400">Choose a pairing and press Start.</div>
        )}
      </div>
    </div>
  );
}
