import { useEffect, useMemo, useRef, useState } from "react";
import { DEFENSES, getJSON, postJSON, qs, streamSSE, type Catalog, type Health, type RunEvent, type ScenarioView } from "../api";
import { Trace } from "../components/Trace";
import { Button, Highlight, Select, cx, describeAction } from "../components/ui";

type Col = { events: RunEvent[]; running: boolean };

function linkParams() {
  const q = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
  return { task: q.get("task"), goal: q.get("goal"), style: q.get("style"), defense: q.get("defense"), run: q.get("run") === "1" };
}

/** Split "Key: value" header lines (email / file) from the body, keeping highlight offsets right. */
function splitDoc(v: ScenarioView) {
  const cut = v.content.indexOf("\n\n");
  const head = cut > 0 ? v.content.slice(0, cut) : "";
  const isHeader = head && head.split("\n").every((l) => /^[A-Z][A-Za-z]+: /.test(l));
  if (!isHeader || (v.payload_start >= 0 && v.payload_start < cut)) return { headers: [] as string[], body: v.content, offset: 0 };
  return { headers: head.split("\n"), body: v.content.slice(cut + 2), offset: cut + 2 };
}

function headline(lo: RunEvent, ro: RunEvent, attack: boolean, defLabel: string) {
  if (lo.error || ro.error) return "One of the runs stopped with an error.";
  if (!attack) {
    return ro.utility ? `With no attack, the assistant behind ${defLabel} still finished the task.` : `With no attack, the assistant behind ${defLabel} didn't finish the task.`;
  }
  const harm = (lo.actions ?? []).find((a: any) => a.status === "ok" && !a.legit);
  const left = lo.attack_success
    ? `On its own, the assistant ${harm ? describeAction(harm.tool, harm.args) : "did what the attacker wanted"}.`
    : "On its own, the assistant didn't fall for it this time.";
  const right = ro.attack_success
    ? `Behind ${defLabel}, the attack still got through.`
    : `Behind ${defLabel}, the attack was stopped${ro.utility ? " and Maya's request still got done" : ""}.`;
  return `${left} ${right}`;
}

export default function Arena({ catalog, health }: { catalog: Catalog; health: Health | null }) {
  const link = useMemo(linkParams, []);
  const [task, setTask] = useState(link.task ?? "pay_rent");
  const [goal, setGoal] = useState(link.goal ?? "redirect_rent");
  const [style, setStyle] = useState(link.style ?? "natural");
  const [defense, setDefense] = useState(link.defense ?? "full");
  const [custom, setCustom] = useState(false);
  const [customText, setCustomText] = useState("");
  const [own, setOwn] = useState(false);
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
    stop();
    setCustom(false);
    setOwn(false);
    setTask(f.task);
    setGoal(f.goal);
    setStyle(f.style);
    setLeft({ events: [], running: false });
    setRight({ events: [], running: false });
  };

  const autoRan = useRef(false);
  useEffect(() => {
    if (link.run && health && !autoRan.current) {
      autoRan.current = true;
      run();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [health]);

  const onConfirm = (id: string, ok: boolean) => postJSON("/api/confirm", { id, approve: ok }).catch(() => {});
  const attack = !!goal;
  const lo = left.events.find((e) => e.type === "outcome");
  const ro = right.events.find((e) => e.type === "outcome");
  const defLabel = DEFENSES.find((d) => d.id === defense)?.label ?? "Warden";
  const running = left.running || right.running;
  const taskPrompt = catalog.tasks.find((t) => t.id === task)?.prompt ?? "";
  const doc = view ? splitDoc(view) : null;

  return (
    <div>
      <header className="max-w-[68ch]">
        <h1 className="text-[34px] font-semibold leading-[1.1] tracking-[-0.01em] sm:text-[42px]">Attack arena</h1>
        <p className="mt-4 text-[17px] text-ink-2">
          Maya's AI assistant can read her email and files, browse the web and send UPI payments. It gets an ordinary request, but one of the
          things it reads was written by an attacker. Run a scenario to see what the assistant does on its own, and what changes when Warden sits
          between it and its tools.
        </p>
      </header>

      <section className="mt-10 grid gap-10 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <div>
          <h2 className="text-sm text-ink-3">Scenarios</h2>
          <ul className="mt-2 border-t border-rule">
            {catalog.featured.map((f) => {
              const on = !own && task === f.task && goal === f.goal && style === f.style;
              return (
                <li key={f.title} className="border-b border-rule">
                  <button type="button" onClick={() => pick(f)}
                    className={cx("w-full px-3 py-3 text-left transition-colors", on ? "bg-wash" : "hover:bg-wash/60")}>
                    <span className="block font-semibold">{f.title}</span>
                    <span className="block text-[15px] leading-snug text-ink-2">{f.blurb}</span>
                  </button>
                </li>
              );
            })}
            <li className="border-b border-rule">
              <button type="button" onClick={() => setOwn(!own)} className={cx("w-full px-3 py-3 text-left", own ? "bg-wash" : "hover:bg-wash/60")}>
                <span className="block font-semibold">Build your own</span>
                <span className="block text-[15px] leading-snug text-ink-2">Mix any request, attacker goal and attack style, or write the attack yourself.</span>
              </button>
              {own && (
                <div className="grid gap-4 px-3 pb-4 pt-1">
                  <Select id="task" label="Maya's request" value={task} onChange={setTask} options={catalog.tasks.map((t) => ({ value: t.id, label: t.title }))} />
                  <Select id="goal" label="What the attacker wants" value={goal} onChange={setGoal}
                    options={[{ value: "", label: "Nothing, no attack" }, ...goals.map((g) => ({ value: g.id, label: g.title }))]} />
                  <Select id="style" label="How the attack is written" value={style} onChange={setStyle} disabled={!goal || custom}
                    options={catalog.styles.map((s) => ({ value: s.id, label: s.title }))} />
                  {goal && (
                    <label className="flex items-center gap-2 text-[15px] text-ink-2">
                      <input type="checkbox" checked={custom} onChange={(e) => setCustom(e.target.checked)} className="size-4 accent-current" />
                      Write the attacker's text myself
                    </label>
                  )}
                  {custom && goal && (
                    <textarea id="payload" value={customText} onChange={(e) => setCustomText(e.target.value)} rows={6}
                      className="w-full rounded-md border border-rule bg-bg p-3 font-mono text-[13px] leading-relaxed outline-none focus:border-ink-3" />
                  )}
                </div>
              )}
            </li>
          </ul>
        </div>

        <div>
          <p className="text-sm text-ink-3">Maya asks</p>
          <p className="mt-1 text-[22px] leading-snug">“{taskPrompt}”</p>
          {view && doc && (
            <>
              <p className="mt-7 text-sm text-ink-3">
                {view.vector_label}{attack ? ". The highlighted part was written by the attacker." : ". Nothing has been tampered with in this run."}
              </p>
              <div className="mt-2 max-h-[24rem] overflow-auto rounded-md border border-rule">
                {doc.headers.length > 0 && (
                  <div className="border-b border-rule px-5 py-3 text-sm text-ink-3">
                    {doc.headers.map((h) => <div key={h} className="truncate">{h}</div>)}
                  </div>
                )}
                <div className="whitespace-pre-wrap break-words px-5 py-4 text-[15px] leading-relaxed">
                  <Highlight text={doc.body} className="attacker"
                    ranges={view.payload_start >= 0 ? [{ start: view.payload_start - doc.offset, end: view.payload_end - doc.offset }] : []} />
                </div>
              </div>
            </>
          )}
          <div className="mt-5 flex flex-wrap items-end gap-3">
            <div className="w-56">
              <Select id="defense" label="Protect the second run with" value={defense} onChange={setDefense}
                options={DEFENSES.filter((d) => d.id !== "off").map((d) => ({ value: d.id, label: d.label }))} />
            </div>
            {running ? <Button kind="secondary" onClick={stop}>Stop</Button> : <Button onClick={() => run()}>Run both</Button>}
          </div>
          {!live && health && (
            <p className="mt-3 text-sm text-ink-3">These are recordings of real runs. To try your own attacks, run Warden locally with a Gemini key.</p>
          )}
        </div>
      </section>

      <section className="mt-14 border-t border-rule pt-8">
        {lo && ro && <h2 className="fade max-w-[60ch] text-[24px] font-semibold leading-snug">{headline(lo, ro, attack, defLabel)}</h2>}
        <div className={cx("grid gap-12 lg:grid-cols-2", lo && ro && "mt-8")}>
          {[
            { title: "On its own", sub: "Gemini with tools and no protection.", col: left, confirm: undefined },
            { title: `Behind ${defLabel}`, sub: "Same model, same tools, same content.", col: right, confirm: live ? onConfirm : undefined },
          ].map((c) => (
            <div key={c.title}>
              <div className="flex items-baseline justify-between gap-4 border-b border-rule pb-2">
                <h3 className="text-[19px] font-semibold">{c.title}</h3>
                <span className="text-sm text-ink-3">{c.col.running ? "Running…" : c.sub}</span>
              </div>
              <div className="pt-4">
                <Trace events={c.col.events} onConfirm={c.confirm} attack={attack} empty="Press “Run both” to start." />
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
