"use client";

import { useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { count, utcClock, utcDay, utcShort } from "@/lib/format";
import type { Severity } from "@/lib/types";
import { SEVERITY_COLOR, SEVERITY_ORDER, SeverityBadge } from "./badges";
import { Button, Table, Td, Th } from "./ui";

type Point = { at: string; count: number };

/** One measure over time. The table view holds the same numbers for readers who need them. */
export function TimeChart({ points, label, bucket }: { points: Point[]; label: string; bucket: string }) {
  const [table, setTable] = useState(false);
  const tick = bucket === "1 day" ? utcDay : bucket === "6 hours" ? utcShort : utcClock;
  const total = points.reduce((sum, p) => sum + p.count, 0);
  return (
    <div>
      <div className="mb-2 flex items-center justify-between">
        <p className="text-[13px] text-ink-2">{count(total)} in total, per {bucket.replace(/^1 /, "")}, UTC</p>
        <Button size="sm" variant="ghost" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Show chart" : "Show table"}</Button>
      </div>
      {table ? (
        <div className="max-h-52 overflow-y-auto">
          <Table label={`${label} as a table`}>
            <thead><tr><Th>Time (UTC)</Th><Th className="text-right">{label}</Th></tr></thead>
            <tbody>{points.map((p) => <tr key={p.at}><Td className="py-1.5">{utcShort(p.at)}</Td><Td className="py-1.5 text-right tnum">{count(p.count)}</Td></tr>)}</tbody>
          </Table>
        </div>
      ) : (
        <div className="h-52" role="img" aria-label={`${label} over time. ${count(total)} in total.`}>
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={points} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
              <CartesianGrid vertical={false} stroke="var(--color-line)" />
              <XAxis dataKey="at" tickFormatter={tick} minTickGap={40} tickLine={false} axisLine={{ stroke: "var(--color-line-strong)" }} tick={{ fill: "var(--color-ink-2)", fontSize: 12 }} />
              <YAxis allowDecimals={false} width={44} tickLine={false} axisLine={false} tickFormatter={count} tick={{ fill: "var(--color-ink-2)", fontSize: 12 }} />
              <Tooltip cursor={{ stroke: "var(--color-ink-3)", strokeWidth: 1 }}
                content={({ active, payload }) => {
                  const point = payload?.[0]?.payload as Point | undefined;
                  if (!active || !point) return null;
                  return (
                    <div className="rounded-md border border-line-strong bg-raised px-3 py-2">
                      <p className="font-semibold tnum">{count(point.count)}</p>
                      <p className="text-[13px] text-ink-2">{utcShort(point.at)}</p>
                    </div>
                  );
                }} />
              <Area type="linear" dataKey="count" stroke="var(--color-accent)" strokeWidth={2} fill="var(--color-accent)" fillOpacity={0.1} isAnimationActive={false} dot={points.length < 2} activeDot={{ r: 4, stroke: "var(--color-panel)", strokeWidth: 2 }} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}

/** Horizontal bars as plain HTML. Every value is written next to its bar. */
export function BarList({ items, empty }: {
  items: { key: string; label: React.ReactNode; value: number; color?: string; title?: string }[]; empty: string;
}) {
  if (!items.some((i) => i.value > 0)) return <p className="py-6 text-center text-ink-2">{empty}</p>;
  const max = Math.max(...items.map((i) => i.value));
  return (
    <ul className="space-y-2.5">
      {items.map((item) => (
        <li key={item.key} title={item.title}>
          <div className="mb-1 flex items-baseline justify-between gap-3">
            <span className="min-w-0 truncate">{item.label}</span>
            <span className="tnum text-ink-2">{count(item.value)}</span>
          </div>
          <div className="h-1.5" aria-hidden>
            {item.value > 0 && <div className="h-full rounded-r" style={{ width: `${Math.max(1, (item.value / max) * 100)}%`, background: item.color ?? "var(--color-accent)" }} />}
          </div>
        </li>
      ))}
    </ul>
  );
}

export function SeverityBars({ values }: { values: Partial<Record<Severity, number>> }) {
  return (
    <BarList empty="No alerts in this period."
      items={SEVERITY_ORDER.map((s) => ({ key: s, label: <SeverityBadge value={s} />, value: values[s] ?? 0, color: SEVERITY_COLOR[s] }))} />
  );
}
