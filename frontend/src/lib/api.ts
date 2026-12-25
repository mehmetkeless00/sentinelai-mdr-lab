export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: unknown = null,
  ) {
    super(message);
  }

  /** Field problems from a 422 answer, as one readable line. */
  get summary(): string {
    if (Array.isArray(this.details)) {
      const parts = this.details
        .filter((d): d is { field: string; message: string } => typeof d?.message === "string")
        .map((d) => `${d.field}: ${d.message}`);
      if (parts.length) return `${this.message}. ${parts.join("; ")}`;
    }
    return this.message;
  }
}

type Value = string | number | boolean | null | undefined | string[];

export function query(params: Record<string, Value>): string {
  const out = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) value.forEach((v) => out.append(key, v));
    else out.set(key, String(value));
  }
  const text = out.toString();
  return text ? `?${text}` : "";
}

export async function api<T>(
  path: string,
  options: { method?: string; body?: unknown; form?: FormData; signal?: AbortSignal } = {},
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method: options.method ?? "GET",
      credentials: "same-origin",
      signal: options.signal,
      headers: options.body === undefined ? undefined : { "content-type": "application/json" },
      body: options.form ?? (options.body === undefined ? undefined : JSON.stringify(options.body)),
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(0, "network", "The server cannot be reached. Check that the API is running.");
  }
  if (response.status === 204) return undefined as T;
  const json = await response.json().catch(() => null);
  if (!response.ok) {
    throw new ApiError(
      response.status,
      json?.error?.code ?? "http_error",
      json?.error?.message ?? `The request failed (${response.status}).`,
      json?.error?.details,
    );
  }
  return json as T;
}

export const message = (error: unknown) =>
  error instanceof ApiError ? error.summary : "Something went wrong. Try again.";
