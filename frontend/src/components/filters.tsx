"use client";

import { Search } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { useDebounced } from "@/lib/hooks";
import { words } from "@/lib/format";
import { Input, Select } from "./ui";

type Url = { get: (k: string) => string; set: (c: Record<string, string | null>) => void };

export function SearchBox({ url, label, name = "q", placeholder }: { url: Url; label: string; name?: string; placeholder: string }) {
  const applied = url.get(name);
  const [text, setText] = useState(applied);
  const [seen, setSeen] = useState(applied);
  if (applied !== seen) { setSeen(applied); setText(applied); }
  const settled = useDebounced(text);
  useEffect(() => {
    if (settled === text && settled !== applied) url.set({ [name]: settled });
    // Only a finished edit may write to the URL.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settled]);
  return (
    <label className="relative block min-w-52 flex-1">
      <span className="sr-only">{label}</span>
      <Search className="pointer-events-none absolute top-2.5 left-3 size-4 text-ink-3" aria-hidden />
      <Input value={text} onChange={(e) => setText(e.target.value)} placeholder={placeholder} maxLength={200} className="pl-9" type="search" />
    </label>
  );
}

export function FilterSelect({ url, name, label, options, all = "All", initial = "" }: {
  url: Url; name: string; label: string; options: (string | [string, string])[]; all?: string | null; initial?: string;
}) {
  return (
    <label className="flex flex-col gap-1 text-[13px] text-ink-2">
      {label}
      <Select className="min-w-32 text-sm" value={url.get(name) || initial} onChange={(e) => url.set({ [name]: e.target.value === initial ? null : e.target.value })}>
        {all !== null && <option value="">{all}</option>}
        {options.map((o) => { const [value, text] = Array.isArray(o) ? o : [o, words(o)]; return <option key={value} value={value}>{text}</option>; })}
      </Select>
    </label>
  );
}

export function RangeFilter({ url, initial = "" }: { url: Url; initial?: string }) {
  const range = url.get("range") || initial;
  return (
    <>
      <FilterSelect url={url} name="range" label="Time range" all={initial ? null : "All time"} initial={initial}
        options={[["1h", "Last hour"], ["6h", "Last 6 hours"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["custom", "Custom (UTC)"]]} />
      {range === "custom" && ["start", "end"].map((k) => (
        <label key={k} className="flex flex-col gap-1 text-[13px] text-ink-2">
          {k === "start" ? "From (UTC)" : "To (UTC)"}
          <Input type="datetime-local" className="text-sm" value={url.get(k)} onChange={(e) => url.set({ [k]: e.target.value })} />
        </label>
      ))}
    </>
  );
}

export const FilterRow = ({ children }: { children: ReactNode }) => (
  <div className="mb-4 flex flex-wrap items-end gap-3">{children}</div>
);
