const DATE = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC", year: "numeric", month: "short", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
});
const SHORT = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
});
const DAY = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", month: "short", day: "2-digit" });
const CLOCK = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC", hour: "2-digit", minute: "2-digit", hour12: false,
});

/** All times are shown in UTC, so analysts in different places read the same clock. */
export const utc = (value: string | null | undefined) => (value ? DATE.format(new Date(value)) : "-");
export const utcShort = (value: string) => SHORT.format(new Date(value));
export const utcDay = (value: string) => DAY.format(new Date(value));
export const utcClock = (value: string) => CLOCK.format(new Date(value));

export const count = (value: number) => value.toLocaleString("en-US");

const ACRONYM = /\b(dns|edr|ip|url|llm|ftp|ssh)\b/g;
const OPERATORS: Record<string, string> = {
  eq: "is", neq: "is not", in: "is one of", not_in: "is none of", contains_any: "contains any of", startswith: "starts with",
  endswith: "ends with", gt: "is more than", gte: "is at least", lt: "is less than", lte: "is at most", cidr: "is in network",
};
export const operator = (op: string) => OPERATORS[op] ?? op;

export function words(value: string | null | undefined): string {
  if (!value) return "-";
  const text = value.replaceAll("_", " ").replaceAll("-", " ").replace(ACRONYM, (m) => m.toUpperCase());
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "No data";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 90) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172_800) return `${(seconds / 3600).toFixed(1)} h`;
  return `${(seconds / 86_400).toFixed(1)} days`;
}

export function bytes(value: number | null): string {
  if (value === null) return "-";
  const units = ["B", "KB", "MB", "GB"];
  let n = value;
  let i = 0;
  while (n >= 1000 && i < units.length - 1) {
    n /= 1000;
    i += 1;
  }
  return `${n.toFixed(i && n < 100 ? 1 : 0)} ${units[i]}`;
}

export function ago(value: string, now = Date.now()): string {
  const seconds = Math.max(0, (now - new Date(value).getTime()) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86_400)} d ago`;
}
