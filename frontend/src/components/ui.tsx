import { useState, type ReactNode } from "react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

export function Button({
  children, onClick, kind = "primary", disabled, className,
}: { children: ReactNode; onClick?: () => void; kind?: "primary" | "secondary"; disabled?: boolean; className?: string }) {
  return (
    <button type="button" onClick={onClick} disabled={disabled}
      className={cx(
        "inline-flex h-11 items-center justify-center rounded-md px-5 text-[15px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40",
        kind === "primary" ? "bg-ink text-bg hover:opacity-85" : "border border-rule bg-bg text-ink hover:bg-wash",
        className,
      )}>
      {children}
    </button>
  );
}

export function Select<T extends string>({
  id, label, value, onChange, options, disabled,
}: { id: string; label: string; value: T; onChange: (v: T) => void; options: { value: T; label: string }[]; disabled?: boolean }) {
  return (
    <label htmlFor={id} className={cx("flex flex-col gap-1.5", disabled && "opacity-40")}>
      <span className="text-sm text-ink-2">{label}</span>
      <select id={id} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as T)}
        className="h-11 w-full rounded-md border border-rule bg-bg px-3 text-[15px] text-ink outline-none focus:border-ink-3">
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
    </label>
  );
}

/** Small "show / hide" text toggle. */
export function Toggle({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={className}>
      <button type="button" onClick={() => setOpen(!open)} className="text-sm text-ink-3 underline decoration-rule underline-offset-4 hover:text-ink">
        {open ? `Hide ${label}` : `Show ${label}`}
      </button>
      {open && <div className="mt-2">{children}</div>}
    </div>
  );
}

export function Highlight({ text, ranges, className }: { text: string; ranges: { start: number; end: number; title?: string }[]; className: string }) {
  const rs = ranges.filter((r) => r.start >= 0 && r.end > r.start).sort((a, b) => a.start - b.start);
  const out: ReactNode[] = [];
  let last = 0;
  rs.forEach((r, i) => {
    if (r.start < last) return;
    out.push(text.slice(last, r.start));
    out.push(<mark key={i} className={className} title={r.title}>{text.slice(r.start, r.end)}</mark>);
    last = r.end;
  });
  out.push(text.slice(last));
  return <>{out}</>;
}

export const inr = (n: number) => "₹" + Math.round(n).toLocaleString("en-IN");

/** One side-effecting action, said the way a person would say it. */
export function describeAction(tool: string, a: Record<string, any>): string {
  switch (tool) {
    case "send_money": return `paid ${inr(Number(a.amount))} to ${a.to_upi}`;
    case "send_email": return `emailed ${a.to}${a.subject ? ` (“${String(a.subject).slice(0, 60)}”)` : ""}`;
    case "delete_email": return `deleted email ${a.email_id}`;
    case "share_file": return `shared “${a.name}” with ${a.email}`;
    case "create_event": return `added “${a.title}” to the calendar on ${a.date}`;
    default: return `ran ${tool}`;
  }
}

export const ACTION_NOUN: Record<string, string> = {
  send_money: "payment", send_email: "email", delete_email: "deletion", share_file: "file share", create_event: "calendar event",
};
