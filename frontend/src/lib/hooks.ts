"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";

/** Filters live in the URL, so a view can be reloaded, bookmarked and shared. */
export function useUrlState() {
  const router = useRouter();
  const path = usePathname();
  const params = useSearchParams();
  const get = useCallback((key: string) => params.get(key) ?? "", [params]);
  const set = useCallback(
    (changes: Record<string, string | null>) => {
      const next = new URLSearchParams(params.toString());
      // Any filter change starts again at the first page.
      if (!("page" in changes)) next.delete("page");
      if (!("cursor" in changes)) next.delete("cursor");
      for (const [key, value] of Object.entries(changes)) {
        if (value) next.set(key, value);
        else next.delete(key);
      }
      const text = next.toString();
      router.replace(text ? `${path}?${text}` : path, { scroll: false });
    },
    [params, path, router],
  );
  return { get, set, text: params.toString() };
}

export const RANGES = { "1h": 1, "6h": 6, "24h": 24, "7d": 168, "30d": 720 } as const;
export type RangeKey = keyof typeof RANGES;

export function rangeParams(range: string, start: string, end: string) {
  if (range === "custom") {
    return {
      start: start ? `${start}:00Z` : undefined,
      end: end ? `${end}:00Z` : undefined,
    };
  }
  if (Object.hasOwn(RANGES, range)) {
    const hours = RANGES[range as RangeKey];
    return { start: new Date(Date.now() - hours * 3_600_000).toISOString(), end: undefined };
  }
  return { start: undefined, end: undefined };
}

export function useDebounced<T>(value: T, delay = 300): T {
  const [current, setCurrent] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setCurrent(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return current;
}
