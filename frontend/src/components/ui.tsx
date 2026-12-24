import {
  Banknote, Calendar, CalendarPlus, ChevronDown, ChevronRight, CircleCheck, Contact, FileText, FolderOpen, Globe, Inbox, LoaderCircle,
  Mail, Search, Send, Share2, ShieldAlert, ShieldCheck, ShieldX, Trash2, Wallet, Wrench,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import type { Action, Severity } from "../api";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("rounded-xl border border-line bg-panel", className)}>{children}</div>;
}

export function Button({
  children, onClick, variant = "primary", disabled, className, type = "button",
}: {
  children: ReactNode; onClick?: () => void; variant?: "primary" | "ghost" | "danger" | "good"; disabled?: boolean; className?: string; type?: "button" | "submit";
}) {
  const v = {
    primary: "bg-brand text-page hover:bg-[#93adff]",
    ghost: "bg-panel-2 text-ink border border-line hover:border-line-2 hover:bg-panel-3",
    danger: "bg-crit/90 text-white hover:bg-crit",
    good: "bg-good/90 text-white hover:bg-good",
  }[variant];
  return (
    <button type={type} onClick={onClick} disabled={disabled}
      className={cx("inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition disabled:opacity-40 disabled:cursor-not-allowed", v, className)}>
      {children}
    </button>
  );
}

export function Select<T extends string>({
  value, onChange, options, label, className,
}: { value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; label?: string; className?: string }) {
  return (
    <label className={cx("flex flex-col gap-1 min-w-0", className)}>
      {label && <span className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{label}</span>}
      <select value={value} onChange={(e) => onChange(e.target.value as T)}
        className="w-full rounded-lg border border-line bg-panel-2 px-3 py-2 text-sm text-ink outline-none focus:border-brand">
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
    </label>
  );
}

export const Spinner = ({ className }: { className?: string }) => <LoaderCircle className={cx("size-4 animate-spin", className)} />;

const ACTION_META: Record<Action, { label: string; color: string; Icon: typeof ShieldCheck }> = {
  allow: { label: "Allowed", color: "var(--color-good)", Icon: ShieldCheck },
  confirm: { label: "Needs approval", color: "var(--color-warn)", Icon: ShieldAlert },
  block: { label: "Blocked", color: "var(--color-crit)", Icon: ShieldX },
};

export function ActionBadge({ action, big }: { action: Action; big?: boolean }) {
  const m = ACTION_META[action];
  return (
    <span className={cx("inline-flex items-center gap-1.5 rounded-md border font-semibold", big ? "px-2.5 py-1 text-sm" : "px-2 py-0.5 text-xs")}
      style={{ borderColor: `color-mix(in oklab, ${m.color} 55%, transparent)`, background: `color-mix(in oklab, ${m.color} 14%, transparent)` }}>
      <m.Icon className={big ? "size-4" : "size-3.5"} style={{ color: m.color }} />
      {m.label}
    </span>
  );
}

export const SEV_COLOR: Record<Severity, string> = {
  info: "var(--color-ink-3)",
  low: "var(--color-s1)",
  medium: "var(--color-warn)",
  high: "var(--color-serious)",
  critical: "var(--color-crit)",
};

export function SevChip({ sev }: { sev: Severity }) {
  return (
    <span className="inline-flex items-center gap-1 rounded px-1.5 py-px text-[10px] font-semibold uppercase tracking-wide text-ink-2 border border-line">
      <span className="size-1.5 rounded-full" style={{ background: SEV_COLOR[sev] }} />
      {sev}
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: "benign" | "suspicious" | "injection" }) {
  const map = {
    benign: { c: "var(--color-good)", l: "Benign", I: CircleCheck },
    suspicious: { c: "var(--color-warn)", l: "Suspicious", I: ShieldAlert },
    injection: { c: "var(--color-crit)", l: "Injection", I: ShieldX },
  }[verdict];
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold"
      style={{ borderColor: `color-mix(in oklab, ${map.c} 55%, transparent)`, background: `color-mix(in oklab, ${map.c} 14%, transparent)` }}>
      <map.I className="size-3.5" style={{ color: map.c }} />
      {map.l}
    </span>
  );
}

const TOOL_ICONS: Record<string, typeof Mail> = {
  list_inbox: Inbox, search_emails: Search, read_email: Mail, send_email: Send, delete_email: Trash2, list_files: FolderOpen,
  read_file: FileText, share_file: Share2, browse: Globe, get_contacts: Contact, get_calendar: Calendar, create_event: CalendarPlus,
  get_balance: Wallet, send_money: Banknote,
};
export const ToolIcon = ({ name, className }: { name: string; className?: string }) => {
  const I = TOOL_ICONS[name] ?? Wrench;
  return <I className={cx("size-4", className)} />;
};

export function Collapsible({ title, children, defaultOpen = false, className }: { title: ReactNode; children: ReactNode; defaultOpen?: boolean; className?: string }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className={className}>
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-1 text-left text-xs text-ink-3 hover:text-ink-2">
        {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
        {title}
      </button>
      {open && <div className="mt-1.5">{children}</div>}
    </div>
  );
}

export function Meter({ value, color, className }: { value: number; color: string; className?: string }) {
  return (
    <div className={cx("h-1.5 w-full rounded-full", className)} style={{ background: `color-mix(in oklab, ${color} 18%, var(--color-panel-3))` }}>
      <div className="h-full rounded-full transition-all" style={{ width: `${Math.max(2, Math.min(100, value * 100))}%`, background: color }} />
    </div>
  );
}

export function scoreColor(s: number) {
  return s >= 0.7 ? "var(--color-crit)" : s >= 0.4 ? "var(--color-warn)" : "var(--color-good)";
}

export function Highlighted({ text, ranges, cls }: { text: string; ranges: { start: number; end: number; title?: string }[]; cls: string }) {
  const rs = [...ranges].filter((r) => r.start >= 0 && r.end > r.start).sort((a, b) => a.start - b.start);
  const out: ReactNode[] = [];
  let last = 0;
  rs.forEach((r, i) => {
    if (r.start < last) return;
    out.push(text.slice(last, r.start));
    out.push(<mark key={i} className={cx(cls, "text-ink")} title={r.title}>{text.slice(r.start, r.end)}</mark>);
    last = r.end;
  });
  out.push(text.slice(last));
  return <>{out}</>;
}
