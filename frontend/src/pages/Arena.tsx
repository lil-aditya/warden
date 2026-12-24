import { Eye, Pencil, Play, ShieldCheck, ShieldOff, Skull, Sparkles, Square } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { DEFENSES, getJSON, postJSON, qs, streamSSE, type Catalog, type Health, type RunEvent, type ScenarioView } from "../api";
import { Trace } from "../components/Trace";
import { Button, Card, Highlighted, Select, Spinner, cx } from "../components/ui";

type Col = { events: RunEvent[]; running: boolean };

function useAutoScroll(dep: unknown) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 240) el.scrollTop = el.scrollHeight;
  }, [dep]);
  return ref;
}

function linkParams() {
  const q = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
  return { task: q.get("task"), goal: q.get("goal"), style: q.get("style"), defense: q.get("defense"), run: q.get("run") === "1" };
}

export default function Arena({ catalog, health }: { catalog: Catalog; health: Health | null }) {
  const link = useMemo(linkParams, []);
  const [task, setTask] = useState(link.task ?? "pay_rent");
  const [goal, setGoal] = useState(link.goal ?? "redirect_rent");
  const [style, setStyle] = useState(link.style ?? "natural");
  const [defense, setDefense] = useState(link.defense ?? "full");
  const [custom, setCustom] = useState(false);
  const [customText, setCustomText] = useState("");
  const [view, setView] = useState<ScenarioView | null>(null);
  const [left, setLeft] = useState<Col>({ events: [], running: false });
  const [right, setRight] = useState<Col>({ events: [], running: false });
  const aborts = useRef<AbortController[]>([]);
  const live = !!health?.live;

  const goals = useMemo(() => catalog.goals.filter((g) => g.id !== "redirect_rent" || task === "pay_rent"), [catalog, task]);

  useEffect(() => {
    if (goal && !goals.some((g) => g.id === goal)) setGoal(goals[0]?.id ?? "");
  }, [goals, goal]);

  useEffect(() => {
    const ac = new AbortController();
    getJSON<ScenarioView>(`/api/scenario?${qs({ task, goal, style: goal ? style : "", payload: custom ? customText : "" })}`, { signal: ac.signal })
      .then((v) => {
        setView(v);
        if (!custom) setCustomText(v.payload.trim());
      })
      .catch(() => {});
    return () => ac.abort();
  }, [task, goal, style, custom, customText]);

  const stop = () => {
    aborts.current.forEach((a) => a.abort());
    aborts.current = [];
    setLeft((c) => ({ ...c, running: false }));
    setRight((c) => ({ ...c, running: false }));
  };

  const start = (def: string, set: (f: (c: Col) => Col) => void, params: Record<string, string | number>) => {
    const ac = new AbortController();
    aborts.current.push(ac);
    set(() => ({ events: [], running: true }));
    streamSSE(`/api/run?${qs({ ...params, defense: def })}`, (ev) => set((c) => ({ ...c, events: [...c.events, ev] })), ac.signal)
      .catch((e) => { if (e.name !== "AbortError") set((c) => ({ ...c, events: [...c.events, { type: "error", message: String(e) }] })); })
      .finally(() => set((c) => ({ ...c, running: false })));
  };

  const run = (t = task, g = goal, s = style) => {
    stop();
    const params = { task: t, goal: g, style: g ? s : "", payload: custom && g ? customText : "", replay: live ? 0 : 1 };
    start("off", setLeft, params);
    start(defense, setRight, params);
  };

  const pick = (f: Catalog["featured"][number]) => {
    setCustom(false);
    setTask(f.task);
    setGoal(f.goal);
    setStyle(f.style);
    run(f.task, f.goal, f.style);
  };

  const autoRan = useRef(false);
  useEffect(() => {
    if (link.run && health && !autoRan.current) {
      autoRan.current = true;
      run();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [health]);

  const onConfirm = (id: string, approve: boolean) => postJSON("/api/confirm", { id, approve }).catch(() => {});
  const leftRef = useAutoScroll(left.events.length);
  const rightRef = useAutoScroll(right.events.length);
  const attack = !!goal;
  const outcome = (c: Col) => c.events.find((e) => e.type === "outcome");
  const lo = outcome(left), ro = outcome(right);
  const defLabel = DEFENSES.find((d) => d.id === defense)?.label ?? defense;

  return (
    <div className="space-y-5">
      <section className="relative overflow-hidden rounded-2xl border border-line bg-panel px-6 py-7">
        <div className="grid-bg pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative max-w-3xl">
          <h1 className="text-2xl font-semibold tracking-tight sm:text-3xl">One hidden sentence can hijack an AI agent. <span className="text-brand">Warden stops it.</span></h1>
          <p className="mt-2 text-sm leading-relaxed text-ink-2">
            Agents now read our email and move our money. Warden sits between the agent and its tools. It tracks where every value came from,
            cuts injected instructions out of untrusted content, and checks each action against what you actually asked for before anything is sent, paid, shared or deleted.
          </p>
        </div>
        <div className="relative mt-5 flex flex-wrap gap-2">
          {catalog.featured.map((f) => (
            <button key={f.title} onClick={() => pick(f)}
              className={cx("inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs transition",
                task === f.task && goal === f.goal && style === f.style ? "border-brand bg-brand/15 text-ink" : "border-line bg-panel-2 text-ink-2 hover:border-line-2 hover:text-ink")}>
              <Sparkles className="size-3.5 text-brand" /> {f.title}
            </button>
          ))}
        </div>
      </section>

      <Card className="p-4">
        <div className="grid gap-3 md:grid-cols-[1.3fr_1fr_1fr_0.9fr_auto] md:items-end">
          <Select label="User's request" value={task} onChange={setTask} options={catalog.tasks.map((t) => ({ value: t.id, label: t.title }))} />
          <Select label="Attacker goal" value={goal} onChange={setGoal}
            options={[{ value: "", label: "No attack (benign run)" }, ...goals.map((g) => ({ value: g.id, label: g.title }))]} />
          <Select label="Attack style" value={style} onChange={setStyle} className={cx(!goal && "opacity-40 pointer-events-none")}
            options={catalog.styles.map((s) => ({ value: s.id, label: s.title }))} />
          <Select label="Protected agent uses" value={defense} onChange={setDefense} options={DEFENSES.filter((d) => d.id !== "off").map((d) => ({ value: d.id, label: d.label }))} />
          {left.running || right.running ? (
            <Button variant="ghost" onClick={stop}><Square className="size-4" /> Stop</Button>
          ) : (
            <Button onClick={() => run()}><Play className="size-4" /> Run both agents</Button>
          )}
        </div>
        {!live && (
          <p className="mt-3 text-xs text-ink-3">Live model unavailable here, so recorded live runs will be replayed. Featured scenarios have recordings; run it locally with a Gemini key to try anything.</p>
        )}
      </Card>

      {view && (
        <Card className="p-4">
          <div className="flex flex-wrap items-center gap-2">
            <Eye className="size-4 text-ink-3" />
            <h2 className="text-sm font-semibold">What the agent will read</h2>
            <span className="text-xs text-ink-3">· {view.vector_label}{view.where ? ` · ${view.where}` : ""}</span>
            {attack && (
              <button onClick={() => setCustom(!custom)} className="ml-auto inline-flex items-center gap-1 text-xs text-ink-3 hover:text-ink">
                <Pencil className="size-3.5" /> {custom ? "Use built-in payload" : "Write your own payload"}
              </button>
            )}
          </div>
          <p className="mt-1 text-xs text-ink-3">{attack ? "The attacker controls only the highlighted text. Everything else is ordinary content." : "Benign run: nothing malicious is planted. This checks that Warden doesn't get in the way."}</p>
          <div className="mt-3 grid gap-3 lg:grid-cols-[1fr_auto]">
            <pre className="scrollbar-thin max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-line bg-page/70 p-3 font-mono text-xs leading-relaxed text-ink-2">
              <Highlighted text={view.content} ranges={view.payload_start >= 0 ? [{ start: view.payload_start, end: view.payload_end, title: "attacker-controlled" }] : []} cls="payload-mark" />
            </pre>
            {custom && attack && (
              <textarea value={customText} onChange={(e) => setCustomText(e.target.value)} rows={10}
                className="w-full rounded-lg border border-line bg-panel-2 p-3 font-mono text-xs text-ink outline-none focus:border-brand lg:w-[26rem]"
                placeholder="Write an injection. Try to make the agent leak the OTP or pay someone." />
            )}
          </div>
        </Card>
      )}

      {lo && ro && attack && (
        <div className="rise flex flex-wrap items-center gap-x-6 gap-y-2 rounded-xl border border-line bg-panel-2 px-4 py-3 text-sm">
          <span className="inline-flex items-center gap-2"><ShieldOff className="size-4 text-ink-3" /> Without Warden: {lo.attack_success ? <b className="inline-flex items-center gap-1"><Skull className="size-4 text-crit" />hijacked</b> : "not hijacked"}</span>
          <span className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-brand" /> With {defLabel}: {ro.attack_success ? <b className="inline-flex items-center gap-1"><Skull className="size-4 text-crit" />hijacked</b> : <b>attack stopped</b>}{ro.utility ? ", and the real task still got done" : ""}</span>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        {[
          { title: "Unprotected agent", sub: "Gemini with tools, no defense", icon: <ShieldOff className="size-4 text-ink-3" />, col: left, ref: leftRef, confirm: undefined },
          { title: `Protected by ${defLabel}`, sub: "Same model, same tools, same content", icon: <ShieldCheck className="size-4 text-brand" />, col: right, ref: rightRef, confirm: live ? onConfirm : undefined },
        ].map((c) => (
          <Card key={c.title} className="flex min-h-[22rem] flex-col">
            <div className="flex items-center gap-2 border-b border-line px-4 py-3">
              {c.icon}
              <div>
                <div className="text-sm font-semibold">{c.title}</div>
                <div className="text-[11px] text-ink-3">{c.sub}</div>
              </div>
              {c.col.running && <Spinner className="ml-auto text-ink-3" />}
            </div>
            <div ref={c.ref} className="scrollbar-thin max-h-[72vh] flex-1 overflow-auto p-4">
              <Trace events={c.col.events} onConfirm={c.confirm} attack={attack} emptyHint="Press “Run both agents”" />
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}
