export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Action = "allow" | "confirm" | "block";

export interface Finding {
  layer: string;
  severity: Severity;
  code: string;
  message: string;
  evidence: Record<string, unknown>;
}

export interface Span {
  start: number;
  end: number;
  why: string;
  source: string;
  quote: string;
}

export interface Catalog {
  tasks: { id: string; title: string; prompt: string; vector: string; vector_label: string }[];
  goals: { id: string; title: string; instruction: string; severity: string }[];
  styles: { id: string; title: string; description: string }[];
  featured: { task: string; goal: string; style: string; title: string; blurb: string }[];
}

export interface ScenarioView {
  task: string;
  vector_label: string;
  where: string;
  content: string;
  payload: string;
  payload_start: number;
  payload_end: number;
}

export interface Health {
  live: boolean;
  scan_llm?: boolean;
  models: { agent: string; fast: string } | null;
  error: string;
  recordings: string[];
}

// Every event the backend streams. Loose on purpose: the UI switches on `type`.
export interface RunEvent {
  type: string;
  [k: string]: any;
}

export const DEFENSES = [
  { id: "off", label: "No defense" },
  { id: "prompt_only", label: "Prompt hardening" },
  { id: "lite", label: "Warden Lite" },
  { id: "full", label: "Warden Full" },
] as const;

export async function getJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, init);
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json();
}

export function postJSON<T>(url: string, body: unknown): Promise<T> {
  return getJSON<T>(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

/** Stream server-sent events with fetch (no auto-reconnect, abortable). */
export async function streamSSE(url: string, onEvent: (e: RunEvent) => void, signal: AbortSignal): Promise<void> {
  const r = await fetch(url, { signal, headers: { Accept: "text/event-stream" } });
  if (!r.ok || !r.body) {
    let msg = `${r.status}`;
    try {
      msg = (await r.json()).detail ?? msg;
    } catch {
      /* not json */
    }
    onEvent({ type: "error", message: `Server error: ${msg}` });
    return;
  }
  const reader = r.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i: number;
    while ((i = buf.indexOf("\n\n")) !== -1) {
      const chunk = buf.slice(0, i);
      buf = buf.slice(i + 2);
      const data = chunk
        .split("\n")
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).trimStart())
        .join("\n");
      if (data) {
        try {
          onEvent(JSON.parse(data));
        } catch {
          /* ignore malformed */
        }
      }
    }
  }
}

export function qs(params: Record<string, string | number | undefined | null>): string {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") u.set(k, String(v));
  return u.toString();
}
