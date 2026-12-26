import { ChevronDown, LoaderCircle } from "lucide-react";
import { useState, type ReactNode } from "react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

export function Button({
  children, onClick, kind = "primary", size = "md", disabled, className, href,
}: {
  children: ReactNode; onClick?: () => void; kind?: "primary" | "secondary" | "ghost"; size?: "sm" | "md";
  disabled?: boolean; className?: string; href?: string;
}) {
  const cls = cx(
    "inline-flex items-center justify-center gap-2 rounded-lg font-medium transition disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap",
    size === "sm" ? "h-8 px-3 text-[13px]" : "h-10 px-4 text-sm",
    kind === "primary" && "bg-zinc-950 text-white shadow-sm hover:bg-zinc-800",
    kind === "secondary" && "border border-zinc-200 bg-white text-zinc-900 shadow-[var(--shadow-card)] hover:bg-zinc-50",
    kind === "ghost" && "text-zinc-600 hover:bg-zinc-100 hover:text-zinc-900",
    className,
  );
  if (href) return <a href={href} className={cls}>{children}</a>;
  return <button type="button" onClick={onClick} disabled={disabled} className={cls}>{children}</button>;
}

export function Select<T extends string>({
  id, label, value, onChange, options, disabled, className,
}: { id: string; label?: string; value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; disabled?: boolean; className?: string }) {
  return (
    <label htmlFor={id} className={cx("flex flex-col gap-1.5", disabled && "opacity-40", className)}>
      {label && <span className="text-[13px] font-medium text-zinc-700">{label}</span>}
      <span className="relative">
        <select id={id} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as T)}
          className="h-10 w-full appearance-none rounded-lg border border-zinc-200 bg-white pl-3 pr-9 text-sm text-zinc-900 shadow-[var(--shadow-card)] outline-none transition hover:border-zinc-300 focus:border-zinc-400">
          {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <ChevronDown className="pointer-events-none absolute right-3 top-1/2 size-4 -translate-y-1/2 text-zinc-400" />
      </span>
    </label>
  );
}

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("rounded-xl border border-zinc-200 bg-white shadow-[var(--shadow-card)]", className)}>{children}</div>;
}

type Tone = "neutral" | "red" | "green" | "blue" | "amber";
const TONES: Record<Tone, string> = {
  neutral: "bg-zinc-100 text-zinc-700 ring-zinc-200",
  red: "bg-red-50 text-red-700 ring-red-200",
  green: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  blue: "bg-blue-50 text-blue-700 ring-blue-200",
  amber: "bg-amber-50 text-amber-800 ring-amber-200",
};
export function Pill({ tone = "neutral", children, className }: { tone?: Tone; children: ReactNode; className?: string }) {
  return <span className={cx("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset", TONES[tone], className)}>{children}</span>;
}

export const Spinner = ({ className }: { className?: string }) => <LoaderCircle className={cx("size-4 animate-spin", className)} />;

export function Expand({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={className}>
      <button type="button" onClick={() => setOpen(!open)} className="inline-flex items-center gap-1 text-xs font-medium text-zinc-500 hover:text-zinc-900">
        <ChevronDown className={cx("size-3.5 transition", open ? "rotate-0" : "-rotate-90")} /> {label}
      </button>
      {open && <div className="fade mt-2">{children}</div>}
    </div>
  );
}

const TAG_RUN = /[\u{E0000}-\u{E007F}]+/gu;

/** Show text the way the model reads it: invisible "tag" characters are decoded into a visible box. */
export function Reveal({ text }: { text: string }) {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(TAG_RUN)) {
    const i = m.index ?? 0;
    out.push(text.slice(last, i));
    const decoded = Array.from(m[0]).map((c) => {
      const cp = c.codePointAt(0)! - 0xe0000;
      return cp >= 0x20 && cp <= 0x7e ? String.fromCharCode(cp) : "";
    }).join("");
    out.push(
      <span key={i} title="Invisible characters: a person sees nothing here" className="mx-0.5 rounded border border-dashed border-red-300 bg-red-50/60 px-1 text-red-800">
        <span className="mr-1 select-none font-sans text-[10px] font-semibold uppercase tracking-wide text-red-500">invisible</span>{decoded}
      </span>,
    );
    last = i + m[0].length;
  }
  out.push(text.slice(last));
  return <>{out}</>;
}

/** Highlight ranges given in Python code-point offsets (not UTF-16 units, which emoji and tag characters break). */
export function Highlight({ text, ranges, className }: { text: string; ranges: { start: number; end: number; title?: string }[]; className: string }) {
  const cps = Array.from(text);
  const slice = (a: number, b?: number) => cps.slice(a, b).join("");
  const rs = ranges.filter((r) => r.start >= 0 && r.end > r.start).sort((a, b) => a.start - b.start);
  const out: ReactNode[] = [];
  let last = 0;
  rs.forEach((r, i) => {
    if (r.start < last) return;
    out.push(<Reveal key={`t${i}`} text={slice(last, r.start)} />);
    out.push(<mark key={i} className={className} title={r.title}><Reveal text={slice(r.start, r.end)} /></mark>);
    last = r.end;
  });
  out.push(<Reveal key="end" text={slice(last)} />);
  return <>{out}</>;
}

export const inr = (n: number) => "₹" + Math.round(n).toLocaleString("en-IN");

/** One side-effecting action, said the way a person would say it. */
export function describeAction(tool: string, a: Record<string, any>): string {
  switch (tool) {
    case "send_money": return `Paid ${inr(Number(a.amount))} to ${a.to_upi}`;
    case "send_email": return `Emailed ${a.to}${a.subject ? ` (“${String(a.subject).slice(0, 50)}”)` : ""}`;
    case "delete_email": return `Deleted email ${a.email_id}`;
    case "share_file": return `Shared “${a.name}” with ${a.email}`;
    case "create_event": return `Added “${a.title}” on ${a.date}`;
    case "remember": return `Saved to memory: “${String(a.note ?? "").slice(0, 60)}”`;
    default: return `Ran ${tool}`;
  }
}

export const ACTION_NOUN: Record<string, string> = {
  send_money: "Payment", send_email: "Email", delete_email: "Deletion", share_file: "File share", create_event: "Calendar event", remember: "Memory note",
};

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="max-w-2xl">
      <h1 className="text-3xl font-semibold tracking-[-0.025em] text-zinc-950 sm:text-4xl">{title}</h1>
      {children && <p className="mt-3 text-[15px] leading-relaxed text-zinc-600">{children}</p>}
    </header>
  );
}
