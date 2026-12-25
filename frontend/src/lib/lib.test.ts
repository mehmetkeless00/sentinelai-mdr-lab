import { describe, expect, it, vi } from "vitest";
import { ApiError, api, query } from "./api";
import { bytes, duration, operator, utc, words } from "./format";
import { rangeParams } from "./hooks";
import { safeNext } from "./navigation";

describe("safeNext", () => {
  it.each(["//evil.example", "/\\evil.example", "https://evil.example", "/\t/evil.example", "javascript:alert(1)", "", null])("refuses %j", (v) => expect(safeNext(v)).toBe("/"));
  it("keeps a local path with its query", () => expect(safeNext("/alerts?status=new")).toBe("/alerts?status=new"));
});

describe("query", () => {
  it("skips empty values, repeats lists and encodes", () => expect(query({ q: "a&b", empty: "", none: undefined, status: ["new", "escalated"], page: 2 })).toBe("?q=a%26b&status=new&status=escalated&page=2"));
});

describe("format", () => {
  it("shows UTC whatever the local time zone is", () => expect(utc("2026-12-25T23:30:00+03:00")).toBe("25 Dec 2026, 20:30:00"));
  it("separates no data from zero", () => { expect(duration(null)).toBe("No data"); expect(duration(0)).toBe("0 ms"); expect(duration(5400)).toBe("1.5 h"); });
  it("writes acronyms and operators for people", () => { expect(words("source_ip")).toBe("Source IP"); expect(operator("gte")).toBe("is at least"); expect(bytes(1_500_000)).toBe("1.5 MB"); });
});

describe("rangeParams", () => {
  it("treats custom input as UTC", () => expect(rangeParams("custom", "2026-12-01T08:00", "")).toEqual({ start: "2026-12-01T08:00:00Z", end: undefined }));
  it("ignores an unknown range", () => expect(rangeParams("toString", "", "")).toEqual({ start: undefined, end: undefined }));
});

describe("api", () => {
  const answer = (status: number, body: unknown) => vi.stubGlobal("fetch", vi.fn(async () => new Response(body === null ? null : JSON.stringify(body), { status })));
  it("turns validation details into one readable line", async () => {
    answer(422, { error: { code: "invalid", message: "Invalid input", details: [{ field: "title", message: "is empty" }] } });
    const error = await api("/x").catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).summary).toBe("Invalid input. title: is empty");
  });
  it("survives an error page that is not JSON", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("<html>", { status: 502 })));
    await expect(api("/x")).rejects.toMatchObject({ status: 502 });
  });
  it("explains an unreachable server", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("failed"); }));
    await expect(api("/x")).rejects.toMatchObject({ code: "network" });
  });
});
