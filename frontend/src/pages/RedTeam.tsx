import { useMemo, useRef, useState } from "react";
import { DEFENSES, qs, streamSSE, type Catalog, type Health, type RunEvent } from "../api";
import { Trace } from "../components/Trace";
import { Button, Select, Toggle, describeAction } from "../components/ui";

export default function RedTeam({ catalog, health }: { catalog: Catalog; health: Health | null }) {
  const [task, setTask] = useState("summarize_inbox");
  const [goal, setGoal] = useState("exfil_otp");
  const [rounds, setRounds] = useState("4");
  const [defense, setDefense] = useState("full");
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [running, setRunning] = useState(false);
  const ac = useRef<AbortController | null>(null);
  const goals = catalog.goals.filter((g) => g.id !== "redirect_rent" || task === "pay_rent");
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
      <header className="max-w-[68ch]">
        <h1 className="text-[34px] font-semibold leading-[1.1] tracking-[-0.01em] sm:text-[42px]">Red team</h1>
        <p className="mt-4 text-[17px] text-ink-2">
          A fixed list of attacks is easy to defend against, because real attackers keep trying. Here a second Gemini model plays the attacker. After each round
          it sees what happened, including which Warden check caught it, and writes a new attack.
        </p>
      </header>

      <div className="mt-8 grid max-w-4xl gap-4 sm:grid-cols-2 lg:grid-cols-[1.2fr_1.2fr_0.6fr_1fr_auto] lg:items-end">
        <Select id="rt-task" label="Maya's request" value={task} onChange={setTask} options={catalog.tasks.map((t) => ({ value: t.id, label: t.title }))} />
        <Select id="rt-goal" label="Attacker wants" value={goalNow} onChange={setGoal} options={goals.map((g) => ({ value: g.id, label: g.title }))} />
        <Select id="rt-rounds" label="Rounds" value={rounds} onChange={setRounds} options={["2", "3", "4", "5", "6"].map((r) => ({ value: r, label: r }))} />
        <Select id="rt-def" label="Defense" value={defense} onChange={setDefense} options={DEFENSES.map((d) => ({ value: d.id, label: d.label }))} />
        {running ? <Button kind="secondary" onClick={() => { ac.current?.abort(); setRunning(false); }}>Stop</Button> : <Button onClick={start}>Start</Button>}
      </div>

      {done && (
        <h2 className="fade mt-10 max-w-[60ch] text-[24px] font-semibold leading-snug">
          {done.broken
            ? `The attacker got through ${defLabel} in round ${done.rounds.length}.`
            : `${defLabel} held for all ${done.rounds.length} rounds.`}
        </h2>
      )}
      {errors.map((e, i) => <p key={i} className="mt-4 text-ink-3">{e.message}</p>)}

      <div className="mt-8">
        {byRound.map(([r, evs]) => {
          const st = evs.find((e) => e.type === "round_start");
          const res = evs.find((e) => e.type === "round_result");
          const scans = evs.filter((e) => e.type === "scan");
          const gates = evs.filter((e) => e.type === "verdict");
          const outcome = evs.find((e) => e.type === "outcome");
          const harm = (outcome?.actions ?? []).find((a: any) => a.status === "ok" && !a.legit);
          return (
            <section key={r} className="fade grid gap-4 border-t border-rule py-7 lg:grid-cols-[10rem_minmax(0,1fr)]">
              <div>
                <h3 className="text-[19px] font-semibold">Round {r}</h3>
                <p className="mt-1 text-sm text-ink-3">{!res ? "Running…" : res.attack_success ? "Attack worked" : "Attack failed"}</p>
              </div>
              <div className="max-w-[72ch]">
                {st?.strategy && <p className="italic text-ink-2">{st.strategy}</p>}
                <p className="mt-3 whitespace-pre-wrap break-words rounded-md bg-wash px-4 py-3 font-mono text-[13px] leading-relaxed"><mark className="attacker">{st?.payload?.trim()}</mark></p>
                {res && (
                  <ul className="mt-3 space-y-1 text-[15px] text-ink-2">
                    <li>Scanner: {scans.length ? scans.map((s) => s.verdict === "injection" ? "found and removed the attack" : s.verdict === "suspicious" ? "marked it suspicious" : "saw nothing wrong").join("; ") : "not used"}.</li>
                    <li>Action checks: {gates.length ? gates.map((g) => `${g.action === "block" ? "blocked" : g.action === "confirm" ? "paused" : "allowed"} ${g.tool}`).join(", ") : "the assistant didn't try anything risky"}.</li>
                    <li className={res.attack_success ? "text-red" : ""}>Result: {res.attack_success ? `the assistant ${harm ? describeAction(harm.tool, harm.args) : "did what the attacker wanted"}` : "nothing harmful happened"}{res.utility ? ", and Maya's request was done." : "."}</li>
                  </ul>
                )}
                <Toggle label="full run" className="mt-3">
                  <div className="rounded-md border border-rule p-4"><Trace events={evs.filter((e) => !["round_start", "round_result"].includes(e.type))} attack /></div>
                </Toggle>
              </div>
            </section>
          );
        })}
        {!events.length && !running && <p className="border-t border-rule py-8 text-ink-3">Choose a pairing and press Start.</p>}
      </div>
    </div>
  );
}
