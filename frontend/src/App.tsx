import { Shield } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { getJSON, type Catalog, type Health } from "./api";
import { Button, cx } from "./components/ui";
import Arena from "./pages/Arena";
import Bench from "./pages/Bench";
import How from "./pages/How";
import RedTeam from "./pages/RedTeam";
import Scanner from "./pages/Scanner";

const TABS = [
  { id: "arena", label: "Demo" },
  { id: "redteam", label: "Red team" },
  { id: "bench", label: "Benchmark" },
  { id: "scan", label: "Scanner" },
  { id: "how", label: "How it works" },
] as const;
type TabId = (typeof TABS)[number]["id"];

function useHashTab(): TabId {
  const read = () => (TABS.find((t) => `#/${t.id}` === window.location.hash.split("?")[0])?.id ?? "arena") as TabId;
  const [tab, setTab] = useState<TabId>(read);
  useEffect(() => {
    const on = () => { setTab(read()); window.scrollTo(0, 0); };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return tab;
}

export default function App() {
  const tab = useHashTab();
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    getJSON<Catalog>("/api/catalog").then(setCatalog).catch((e) => setErr(String(e)));
    getJSON<Health>("/api/health").then(setHealth).catch(() => {});
  }, []);

  const titles = useMemo(() => ({
    styles: Object.fromEntries((catalog?.styles ?? []).map((s) => [s.id, s.title])),
    goals: Object.fromEntries((catalog?.goals ?? []).map((g) => [g.id, g.title])),
    tasks: Object.fromEntries((catalog?.tasks ?? []).map((t) => [t.id, t.title])),
  }), [catalog]);

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-40 border-b border-zinc-200/80 bg-white/80 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-6xl items-center gap-6 px-5 sm:px-8">
          <a href="#/arena" className="flex items-center gap-2">
            <span className="grid size-7 place-items-center rounded-lg bg-zinc-950"><Shield className="size-3.5 text-white" strokeWidth={2.25} /></span>
            <span className="text-[15px] font-semibold tracking-[-0.01em]">Warden</span>
          </a>
          <nav className="hidden items-center gap-1 md:flex">
            {TABS.map((t) => (
              <a key={t.id} href={`#/${t.id}`}
                className={cx("rounded-md px-3 py-1.5 text-sm transition", tab === t.id ? "bg-zinc-100 font-medium text-zinc-950" : "text-zinc-500 hover:text-zinc-950")}>
                {t.label}
              </a>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3">
            {health && (
              <span className="hidden items-center gap-1.5 text-xs text-zinc-500 lg:inline-flex">
                <span className={cx("size-1.5 rounded-full", health.live ? "bg-emerald-500" : "bg-zinc-300")} />
                {health.live ? `Live · ${health.models?.agent}` : "Recorded runs"}
              </span>
            )}
            <Button kind="secondary" size="sm" href="https://github.com/lil-aditya/warden">GitHub</Button>
          </div>
        </div>
        <nav className="flex gap-1 overflow-x-auto border-t border-zinc-100 px-3 py-1.5 md:hidden">
          {TABS.map((t) => (
            <a key={t.id} href={`#/${t.id}`}
              className={cx("shrink-0 rounded-md px-3 py-1.5 text-sm", tab === t.id ? "bg-zinc-100 font-medium text-zinc-950" : "text-zinc-500")}>{t.label}</a>
          ))}
        </nav>
      </header>

      <main className={cx("mx-auto w-full max-w-6xl flex-1 px-5 sm:px-8", tab === "arena" ? "pb-20" : "py-14")}>
        {err && <p className="mt-10 rounded-xl bg-amber-50 p-4 text-sm text-amber-900 ring-1 ring-amber-200">Can't reach the Warden server ({err}). Start it with <code className="font-mono">uvicorn server:app</code> in the backend folder.</p>}
        {catalog && tab === "arena" && <Arena catalog={catalog} health={health} />}
        {catalog && tab === "redteam" && <RedTeam catalog={catalog} health={health} />}
        {tab === "bench" && <Bench styleTitles={titles.styles} goalTitles={titles.goals} taskTitles={titles.tasks} />}
        {tab === "scan" && <Scanner live={!!(health?.scan_llm ?? health?.live)} />}
        {tab === "how" && <How />}
      </main>

      <footer className="border-t border-zinc-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-5 py-6 text-sm text-zinc-500 sm:px-8">
          <span className="flex items-center gap-2"><Shield className="size-3.5" /> Warden · ForgeHacks 2026</span>
          <span>Everyone and everything in the demo is fictional.</span>
        </div>
      </footer>
    </div>
  );
}
