import { useEffect, useMemo, useState } from "react";
import { getJSON, type Catalog, type Health } from "./api";
import { cx } from "./components/ui";
import Arena from "./pages/Arena";
import Bench from "./pages/Bench";
import How from "./pages/How";
import RedTeam from "./pages/RedTeam";
import Scanner from "./pages/Scanner";

const TABS = [
  { id: "arena", label: "Arena" },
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
      <header className="border-b border-rule">
        <div className="mx-auto flex max-w-[1180px] flex-wrap items-center gap-x-8 gap-y-2 px-5 py-4 sm:px-8">
          <a href="#/arena" className="text-[21px] font-semibold tracking-[-0.01em] no-underline">Warden</a>
          <nav className="flex flex-wrap gap-x-5 gap-y-1 text-[15px]">
            {TABS.map((t) => (
              <a key={t.id} href={`#/${t.id}`}
                className={cx("no-underline underline-offset-[6px]", tab === t.id ? "text-ink underline decoration-ink decoration-[1.5px]" : "text-ink-2 hover:text-ink")}>
                {t.label}
              </a>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-5 text-[15px] text-ink-3">
            <span className="hidden sm:inline">{health === null ? "" : health.live ? `Live, ${health.models?.agent}` : "Showing recorded runs"}</span>
            <a href="https://github.com/lil-aditya/warden" className="text-ink-2 hover:text-ink" target="_blank" rel="noreferrer">GitHub</a>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1180px] flex-1 px-5 py-12 sm:px-8 sm:py-16">
        {err && <p className="text-ink-2">Can't reach the Warden server ({err}). Start it with <code className="font-mono text-[14px]">uvicorn server:app</code> in the backend folder.</p>}
        {catalog && tab === "arena" && <Arena catalog={catalog} health={health} />}
        {catalog && tab === "redteam" && <RedTeam catalog={catalog} health={health} />}
        {tab === "bench" && <Bench styleTitles={titles.styles} goalTitles={titles.goals} taskTitles={titles.tasks} />}
        {tab === "scan" && <Scanner live={!!(health?.scan_llm ?? health?.live)} />}
        {tab === "how" && <How />}
      </main>

      <footer className="border-t border-rule">
        <div className="mx-auto max-w-[1180px] px-5 py-6 text-sm text-ink-3 sm:px-8">
          Warden, made for ForgeHacks 2026. Everyone and everything in the arena is fictional.
        </div>
      </footer>
    </div>
  );
}
