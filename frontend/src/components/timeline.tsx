import { Bell, FileText, ShieldCheck, StickyNote } from "lucide-react";
import Link from "next/link";
import { cn } from "@/lib/cn";
import { utc } from "@/lib/format";
import type { TimelineItem } from "@/lib/types";
import { SeverityBadge } from "./badges";

const ICON = { event: FileText, alert: Bell, action: ShieldCheck, note: StickyNote };

export function Timeline({ items, onEvent }: { items: TimelineItem[]; onEvent?: (id: number) => void }) {
  return (
    <ol className="relative ml-3 space-y-4 border-l border-line-strong pl-6">
      {items.map((t, i) => {
        const Icon = ICON[t.kind];
        return (
          <li key={`${t.kind}-${t.ref_id}-${i}`} className="relative">
            <span className={cn("absolute top-0 -left-[35px] grid size-[22px] place-items-center rounded-full border bg-panel", t.kind === "alert" ? "border-high text-high" : "border-line-strong text-ink-2")}><Icon className="size-3" aria-hidden /></span>
            <p className="text-[13px] text-ink-2 tnum">{utc(t.at)}, {t.kind}</p>
            <div className="flex flex-wrap items-baseline gap-x-3">
              {t.kind === "alert" && t.ref_id ? <Link href={`/alerts/${t.ref_id}`} className="font-medium [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{t.title}</Link>
                : t.kind === "event" && t.ref_id && onEvent ? <button type="button" onClick={() => onEvent(t.ref_id!)} className="text-left [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{t.title}</button>
                : <span className="[overflow-wrap:anywhere]">{t.title}</span>}
              {t.kind === "alert" && t.severity && <SeverityBadge value={t.severity} />}
            </div>
            {t.detail && <p className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">{t.detail}</p>}
          </li>
        );
      })}
    </ol>
  );
}
