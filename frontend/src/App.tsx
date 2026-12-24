import { ChartColumn, Layers, ScanSearch, Shield, Swords, Zap } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { getJSON, type Catalog, type Health } from "./api";
import { cx } from "./components/ui";
import Arena from "./pages/Arena";
import Bench from "./pages/Bench";
import How from "./pages/How";
import RedTeam from "./pages/RedTeam";
import Scanner from "./pages/Scanner";

const TABS = [
  { id: "arena", label: "Attack arena", Icon: Zap },
  { id: "redteam", label: "Red team", Icon: Swords },
  { id: "bench", label: "Benchmark", Icon: ChartColumn },
  { id: "scan", label: "Scanner", Icon: ScanSearch },
  { id: "how", label: "How it works", Icon: Layers },
] as const;
type TabId = (typeof TABS)[number]["id"];

function useHashTab(): [TabId, (t: TabId) => void] {
  const read = () => (TABS.find((t) => `#/${t.id}` === window.location.hash.split("?")[0])?.id ?? "arena") as TabId;
  const [tab, setTab] = useState<TabId>(read);
  useEffect(() => {
    const on = () => setTab(read());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return [tab, (t) => { window.location.hash = `/${t}`; }];
}

export default function App() {
  const [tab, setTab] = useHashTab();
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
    <div className="min-h-screen">
      <header className="sticky top-0 z-40 border-b border-line bg-page/85 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center gap-4 px-4 py-3 sm:px-6">
          <a href="#/arena" className="flex items-center gap-2">
            <span className="grid size-8 place-items-center rounded-lg bg-brand/15"><Shield className="size-4.5 text-brand" /></span>
            <span className="text-[15px] font-semibold tracking-tight">Warden</span>
            <span className="hidden text-xs text-ink-3 sm:inline">a firewall for AI agents</span>
          </a>
          <nav className="ml-2 flex gap-1 overflow-x-auto">
            {TABS.map((t) => (
              <button key={t.id} onClick={() => setTab(t.id)}
                className={cx("inline-flex shrink-0 items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-sm transition",
                  tab === t.id ? "bg-panel-3 text-ink" : "text-ink-3 hover:bg-panel-2 hover:text-ink-2")}>
                <t.Icon className="size-4" /> <span className="hidden md:inline">{t.label}</span>
              </button>
            ))}
          </nav>
          <div className="ml-auto hidden items-center gap-2 rounded-full border border-line bg-panel px-3 py-1 text-xs text-ink-2 lg:flex">
            <span className="size-1.5 rounded-full" style={{ background: health?.live ? "var(--color-good)" : "var(--color-warn)" }} />
            {health === null ? "connecting…" : health.live ? `Live · ${health.models?.agent}` : "Replay mode"}
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {err && <div className="rounded-lg border border-crit/40 bg-crit/10 p-4 text-sm">Can't reach the Warden API ({err}). Start the backend with <code className="font-mono">uvicorn server:app</code>.</div>}
        {catalog && tab === "arena" && <Arena catalog={catalog} health={health} />}
        {catalog && tab === "redteam" && <RedTeam catalog={catalog} health={health} />}
        {tab === "bench" && <Bench styleTitles={titles.styles} goalTitles={titles.goals} taskTitles={titles.tasks} />}
        {tab === "scan" && <Scanner live={!!(health?.scan_llm ?? health?.live)} />}
        {tab === "how" && <How />}
      </main>
      <footer className="mx-auto max-w-7xl px-6 pb-8 text-xs text-ink-3">
        Built for ForgeHacks 2026 · AI + Cybersecurity track · Powered by Gemini · Sandbox only: all people, domains and accounts here are fictional.
      </footer>
    </div>
  );
}
