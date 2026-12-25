import { cn } from "@/lib/cn";
import { words } from "@/lib/format";
import type { Severity } from "@/lib/types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "informational"];
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--color-critical)", high: "var(--color-high)", medium: "var(--color-medium)",
  low: "var(--color-low)", informational: "var(--color-info)",
};
const LEVEL: Record<Severity, number> = { informational: 1, low: 2, medium: 3, high: 4, critical: 5 };

/** Severity as filled steps plus its name, so it never depends on colour alone. */
export function SeverityBadge({ value }: { value: Severity }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="flex items-end gap-px" aria-hidden>
        {[1, 2, 3, 4, 5].map((step) => (
          <span key={step} className="w-[3px] rounded-[1px]"
            style={{ height: 4 + step * 2, background: step <= LEVEL[value] ? SEVERITY_COLOR[value] : "var(--color-line-strong)" }} />
        ))}
      </span>
      {value === "informational" ? "Info" : words(value)}
    </span>
  );
}

const TONES: Record<string, string> = {
  new: "border-accent/60 text-accent-ink", open: "border-accent/60 text-accent-ink",
  escalated: "border-high/60 text-high", critical: "border-critical/70 text-ink",
  malicious: "border-critical/70 text-ink", suspicious: "border-high/60 text-high",
  true_positive: "border-high/60 text-high", contained: "border-good/60 text-ink",
  benign: "border-good/60 text-ink", failed: "border-critical/70 text-ink",
};

export function Tag({ value, label, className }: { value: string; label?: string; className?: string }) {
  return (
    <span className={cn("inline-flex items-center rounded border border-line-strong px-1.5 py-px text-[13px] whitespace-nowrap text-ink-2", TONES[value], className)}>
      {label ?? words(value)}
    </span>
  );
}

export function StatusTag({ status, disposition }: { status: string; disposition: string | null }) {
  return <Tag value={disposition ?? status} />;
}

export function Confidence({ value }: { value: number }) {
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap tnum">
      <span className="h-1 w-10 overflow-hidden rounded-full bg-line-strong" aria-hidden>
        <span className="block h-full bg-ink-2" style={{ width: `${value}%` }} />
      </span>
      {value}
    </span>
  );
}
