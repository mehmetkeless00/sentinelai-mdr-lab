/** Only paths on this site: "//host" and "/\host" would leave it. */
export function safeNext(value: string | null): string {
  if (!value?.startsWith("/")) return "/";
  try {
    const base = "http://site.invalid";
    const url = new URL(value, base);
    return url.origin === base ? url.pathname + url.search : "/";
  } catch {
    return "/";
  }
}
