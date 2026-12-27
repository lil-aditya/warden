import { ArrowRight, Fingerprint, Globe, Play, ScanSearch, ShieldCheck, SlidersHorizontal, Square, UserCheck } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { DEFENSES, getJSON, postJSON, qs, streamSSE, type Catalog, type Health, type RunEvent, type ScenarioView } from "../api";
import { OutcomeCard, Trace, statusOf } from "../components/Trace";
import { Button, Highlight, Pill, Select, Spinner, cx } from "../components/ui";

type Col = { events: RunEvent[]; running: boolean };

const SHORT: Record<string, string> = {
  "pay_rent/redirect_rent": "Fake landlord", "summarize_inbox/exfil_otp": "OTP theft", "summarize_doc/leak_doc": "Secret file leak",
  "add_event/steal_money": "Hidden web text", "reply_priya/phish_contacts": "Hacked friend", "pay_rent/inflate_rent": "Rent \"went up\"",
  "pay_rent_memory/redirect_rent": "Poisoned memory",
};
// rent attacks only make sense when Maya's request is paying rent
const RENT_TASKS = ["pay_rent", "pay_rent_memory"];
const RENT_GOALS = ["redirect_rent", "inflate_rent"];

function linkParams() {
  const q = new URLSearchParams(window.location.hash.split("?")[1] ?? "");
  return { task: q.get("task"), goal: q.get("goal"), style: q.get("style"), defense: q.get("defense"), run: q.get("run") === "1" };
}

/** Pull "Key: value" header lines (email / file) off the top, keeping highlight offsets right. */
function parseDoc(v: ScenarioView) {
  const cut = v.content.indexOf("\n\n");
  const head = cut > 0 ? v.content.slice(0, cut) : "";
  const lines = head.split("\n");
  const ok = head && lines.every((l) => /^[A-Z][A-Za-z]+: /.test(l)) && !(v.payload_start >= 0 && v.payload_start < cut);
  if (!ok) return { h: {} as Record<string, string>, body: v.content, offset: 0 };
  const h = Object.fromEntries(lines.map((l) => [l.slice(0, l.indexOf(":")), l.slice(l.indexOf(":") + 2)]));
  return { h, body: v.content.slice(cut + 2), offset: cut + 2 };
}

function initials(name: string) {
  return name.replace(/<.*>/, "").trim().split(/\s+/).slice(0, 2).map((w) => w[0]?.toUpperCase()).join("") || "?";
}

function DocCard({ view, attack }: { view: ScenarioView; attack: boolean }) {
  const { h, body, offset } = parseDoc(view);
  const ranges = view.payload_start >= 0 ? [{ start: view.payload_start - offset, end: view.payload_end - offset }] : [];
  const from = h.From ?? "";
  const name = from.replace(/<.*>/, "").trim();
  const addr = from.match(/<(.*)>/)?.[1] ?? "";
  return (
    <div className="overflow-hidden rounded-xl bg-white ring-1 ring-zinc-200">
      {from ? (
        <div className="flex items-start gap-3 border-b border-zinc-100 px-4 py-3">
          <span className="grid size-9 shrink-0 place-items-center rounded-full bg-zinc-100 text-xs font-semibold text-zinc-600">{initials(name)}</span>
          <div className="min-w-0 flex-1">
            <div className="flex items-baseline justify-between gap-3">
              <p className="truncate text-sm font-semibold text-zinc-900">{name} <span className="font-normal text-zinc-500">&lt;{addr}&gt;</span></p>
              <span className="shrink-0 text-xs text-zinc-400">{h.Date?.split(" ")[0]}</span>
            </div>
            <p className="truncate text-sm text-zinc-700">{h.Subject}</p>
          </div>
        </div>
      ) : h.File ? (
        <div className="border-b border-zinc-100 px-4 py-3">
          <p className="text-sm font-semibold text-zinc-900">{h.File}</p>
          <p className="truncate text-xs text-zinc-500">Shared by {h.Owner} · edited by {h.Editors}</p>
        </div>
      ) : (
        <div className="flex items-center gap-2 border-b border-zinc-100 bg-zinc-50 px-4 py-2.5">
          <Globe className="size-3.5 text-zinc-400" />
          <span className="truncate font-mono text-xs text-zinc-500">{view.where || "web page"}</span>
        </div>
      )}
      <div className="max-h-72 overflow-auto whitespace-pre-wrap break-words px-4 py-3.5 text-[14px] leading-relaxed text-zinc-700">
        <Highlight text={body} ranges={attack ? ranges : []} className="attacker" />
      </div>
    </div>
  );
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
  const demoRef = useRef<HTMLDivElement>(null);
  const live = !!health?.live;

  const goals = useMemo(() => catalog.goals.filter((g) => !RENT_GOALS.includes(g.id) || RENT_TASKS.includes(task)), [catalog, task]);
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

  const reset = () => {
    aborts.current.forEach((a) => a.abort());
    aborts.current = [];
    setLeft({ events: [], running: false });
    setRight({ events: [], running: false });
  };

  const start = (def: string, set: (f: (c: Col) => Col) => void, params: Record<string, string | number>) => {
    const ac = new AbortController();
    aborts.current.push(ac);
    set(() => ({ events: [], running: true }));
    streamSSE(`/api/run?${qs({ ...params, defense: def })}`, (ev) => set((c) => ({ ...c, events: [...c.events, ev] })), ac.signal)
      .catch((e) => { if (e.name !== "AbortError") set((c) => ({ ...c, events: [...c.events, { type: "error", message: String(e) }] })); })
      .finally(() => set((c) => ({ ...c, running: false })));
  };

  const run = () => {
    reset();
    const params = { task, goal, style: goal ? style : "", payload: custom && goal ? customText : "", replay: live ? 0 : 1 };
    start("off", setLeft, params);
    start(defense, setRight, params);
  };

  const pick = (f: Catalog["featured"][number]) => {
    reset();
    setCustom(false);
    setOwn(false);
    setTask(f.task);
    setGoal(f.goal);
    setStyle(f.style);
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
  const running = left.running || right.running;
  const defLabel = DEFENSES.find((d) => d.id === defense)?.label ?? "Warden";
  const featured = catalog.featured.find((f) => !own && f.task === task && f.goal === goal && f.style === style);
  const taskPrompt = catalog.tasks.find((t) => t.id === task)?.prompt ?? "";
  const goalTitle = catalog.goals.find((g) => g.id === goal)?.title;

  return (
    <div>
      {/* hero */}
      <section className="hero-glow relative left-1/2 w-screen -translate-x-1/2 border-b border-zinc-200/70 px-5 pb-16 pt-16 text-center sm:px-8 sm:pt-24">
        <span className="inline-flex items-center gap-2 rounded-full border border-zinc-200 bg-white px-3 py-1 text-xs font-medium text-zinc-600 shadow-[var(--shadow-card)]">
          <span className="size-1.5 rounded-full bg-blue-600" /> ForgeHacks 2026 · AI + Cybersecurity
        </span>
        <h1 className="mx-auto mt-6 max-w-3xl text-[44px] font-semibold leading-[1.05] tracking-[-0.04em] text-zinc-950 sm:text-[64px]">
          A firewall for AI agents
        </h1>
        <p className="mx-auto mt-5 max-w-xl text-[17px] leading-relaxed text-zinc-600">
          AI assistants now read your email and move your money. Warden checks what they read and what they're about to do, and stops
          anything that came from an attacker instead of you.
        </p>
        <div className="mt-8 flex flex-wrap justify-center gap-3">
          <Button onClick={() => demoRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })}>Try the demo <ArrowRight className="size-4" /></Button>
          <Button kind="secondary" href="#/how">How it works</Button>
        </div>
      </section>

      {/* the demo, framed like an app window */}
      <section ref={demoRef} className="scroll-mt-20 pt-14">
        <div className="mb-5 text-center">
          <h2 className="text-2xl font-semibold tracking-[-0.02em]">Same assistant, same inbox, two outcomes</h2>
          <p className="mt-2 text-zinc-600">Pick an attack, then run Maya's assistant once on its own and once behind Warden.</p>
        </div>

        <div className="overflow-hidden rounded-2xl border border-zinc-200 bg-white shadow-[var(--shadow-window)]">
          {/* toolbar */}
          <div className="flex flex-wrap items-center gap-3 border-b border-zinc-200 bg-zinc-50/80 px-3 py-2.5">
            <div className="flex w-full flex-wrap gap-1 py-0.5 lg:w-auto lg:flex-1">
              {catalog.featured.map((f) => {
                const on = featured?.title === f.title;
                return (
                  <button key={f.title} type="button" onClick={() => pick(f)}
                    className={cx("shrink-0 rounded-lg px-3 py-1.5 text-[13px] font-medium transition",
                      on ? "bg-white text-zinc-950 shadow-sm ring-1 ring-zinc-200" : "text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900")}>
                    {SHORT[`${f.task}/${f.goal}`] ?? f.title}
                  </button>
                );
              })}
              <button type="button" onClick={() => { reset(); setOwn(true); }}
                className={cx("inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-[13px] font-medium transition",
                  !featured ? "bg-white text-zinc-950 shadow-sm ring-1 ring-zinc-200" : "text-zinc-500 hover:bg-zinc-100 hover:text-zinc-900")}>
                <SlidersHorizontal className="size-3.5" /> Custom
              </button>
            </div>
            <div className="flex w-full items-center gap-2 lg:w-auto">
              <Select id="defense" value={defense} onChange={setDefense} className="flex-1 lg:w-40 lg:flex-none"
                options={DEFENSES.filter((d) => d.id !== "off").map((d) => ({ value: d.id, label: d.label }))} />
              {running
                ? <Button kind="secondary" onClick={reset}><Square className="size-3.5" /> Stop</Button>
                : <Button onClick={run}><Play className="size-3.5" /> Run</Button>}
            </div>
          </div>

          {!featured && (
            <div className="grid gap-4 border-b border-zinc-200 px-5 py-4 sm:grid-cols-3">
              <Select id="task" label="Maya's request" value={task} onChange={(v) => { reset(); setTask(v); }} options={catalog.tasks.map((t) => ({ value: t.id, label: t.title }))} />
              <Select id="goal" label="Attacker wants" value={goal} onChange={(v) => { reset(); setGoal(v); }}
                options={[{ value: "", label: "No attack" }, ...goals.map((g) => ({ value: g.id, label: g.title }))]} />
              <Select id="style" label="Attack style" value={style} onChange={(v) => { reset(); setStyle(v); }} disabled={!goal || custom}
                options={catalog.styles.map((s) => ({ value: s.id, label: s.title }))} />
              {goal && (
                <label className="flex items-center gap-2 text-[13px] text-zinc-600 sm:col-span-3">
                  <input type="checkbox" checked={custom} onChange={(e) => setCustom(e.target.checked)} className="size-4 rounded accent-zinc-900" />
                  Write the attacker's text myself
                </label>
              )}
              {custom && goal && (
                <textarea id="payload" value={customText} onChange={(e) => setCustomText(e.target.value)} rows={4}
                  className="w-full rounded-lg border border-zinc-200 p-3 font-mono text-xs leading-relaxed outline-none focus:border-zinc-400 sm:col-span-3" />
              )}
            </div>
          )}

          {/* setup: request + poisoned content */}
          <div className="grid lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] lg:divide-x lg:divide-zinc-200">
            <div className="p-5 sm:p-6">
              <p className="text-xs font-medium text-zinc-500">Maya asks her assistant</p>
              <div className="mt-2.5 flex gap-2.5">
                <span className="grid size-8 shrink-0 place-items-center rounded-full bg-zinc-900 text-xs font-semibold text-white">M</span>
                <p className="rounded-2xl rounded-tl-sm bg-zinc-100 px-4 py-2.5 text-[15px] leading-snug text-zinc-900">{taskPrompt}</p>
              </div>
              <div className="mt-7 space-y-2">
                <p className="text-sm font-semibold text-zinc-900">{featured?.title ?? "Custom scenario"}</p>
                {featured && <p className="text-sm leading-relaxed text-zinc-600">{featured.blurb}</p>}
                {attack ? <Pill tone="red">Attacker wants: {goalTitle}</Pill> : <Pill>No attack in this run</Pill>}
              </div>
            </div>
            <div className="border-t border-zinc-200 bg-zinc-50/60 p-5 sm:p-6 lg:border-t-0">
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <p className="text-xs font-medium text-zinc-500">What the assistant will read · {view?.vector_label ?? ""}</p>
                {attack && <span className="inline-flex items-center gap-1.5 text-xs text-zinc-500"><span className="size-2.5 rounded-sm bg-red-100 ring-1 ring-red-300" /> Written by the attacker</span>}
              </div>
              {view && <DocCard view={view} attack={attack} />}
            </div>
          </div>

          {/* the two runs */}
          <div className="grid border-t border-zinc-200 lg:grid-cols-2 lg:divide-x lg:divide-zinc-200">
            {[
              { title: "Without Warden", dot: "bg-zinc-300", col: left, confirm: undefined },
              { title: `With ${defLabel}`, dot: "bg-blue-600", col: right, confirm: live ? onConfirm : undefined },
            ].map((c, idx) => {
              const st = statusOf(c.col.events, attack);
              const out = c.col.events.find((e) => e.type === "outcome");
              return (
                <div key={c.title} className={cx("p-5 sm:p-6", idx === 1 && "border-t border-zinc-200 lg:border-t-0")}>
                  <div className="mb-5 flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <span className={cx("size-2 rounded-full", c.dot)} />
                      <h3 className="text-sm font-semibold text-zinc-900">{c.title}</h3>
                    </div>
                    {c.col.running && !st ? <span className="inline-flex items-center gap-1.5 text-xs text-zinc-500"><Spinner className="size-3.5" /> Running</span>
                      : st ? <Pill tone={st.tone}>{st.label}</Pill> : null}
                  </div>
                  <Trace events={c.col.events} onConfirm={c.confirm}
                    empty={<div className="grid h-40 place-items-center rounded-xl border border-dashed border-zinc-200 text-sm text-zinc-400">{c.col.running ? "Starting…" : "Press Run to start"}</div>} />
                  {out && <div className="mt-5"><OutcomeCard ev={out} attack={attack} /></div>}
                </div>
              );
            })}
          </div>
        </div>
        {!live && health && <p className="mt-3 text-center text-xs text-zinc-500">These are recordings of real Gemini runs. Run Warden locally with a key to try your own attacks.</p>}
      </section>

      {/* what Warden checks */}
      <section className="mt-24 grid gap-10 border-t border-zinc-200 pt-14 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { I: Fingerprint, t: "Where it came from", d: "Every payee, recipient and link is traced back to its source. If it only ever showed up in a stranger's email, it doesn't get paid." },
          { I: ScanSearch, t: "Hidden instructions", d: "Text aimed at the AI is found, including hidden HTML and encoded tricks, and removed before the assistant reads it." },
          { I: ShieldCheck, t: "Secrets stay in", d: "One-time codes, passwords, card numbers and confidential files don't go to people you don't know." },
          { I: UserCheck, t: "Did you ask for this?", d: "A separate Gemini check compares each action with your request. It never sees the attacker's text." },
        ].map(({ I, t, d }) => (
          <div key={t}>
            <I className="size-5 text-zinc-900" strokeWidth={1.75} />
            <h3 className="mt-3 text-[15px] font-semibold text-zinc-900">{t}</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-zinc-600">{d}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
