import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import type { Analysis } from "@/lib/types";
import { AnalysisPanel, EngineLabel } from "./analysis";
import { SeverityBadge } from "./badges";
import { BarList, TimeChart } from "./charts";
import { Async, Pager, SortTh } from "./ui";

vi.mock("./session", () => ({ useCan: () => false }));

const wrap = (node: ReactNode) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{node}</QueryClientProvider>);
const serve = (routes: Record<string, unknown>) => vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(routes[url.replace("/api/v1", "")]))));

it("names the severity in text, not only by colour", () => {
  render(<SeverityBadge value="critical" />);
  expect(screen.getByText("Critical")).toBeInTheDocument();
});

it("labels rule-based and model text differently", () => {
  const { rerender } = render(<EngineLabel engine="deterministic" model={null} />);
  expect(screen.getByText("Rule-based analysis, no language model used")).toBeInTheDocument();
  rerender(<EngineLabel engine="llm" model="ollama/llama3.2:3b" />);
  expect(screen.getByText(/Written by a local language model \(ollama\/llama3.2:3b\)/)).toBeInTheDocument();
  expect(screen.queryByText(/no language model used/)).toBeNull();
});

it("shows why model output was rejected and none of its text", async () => {
  const rejected = { id: 1, engine: "llm", model: "m", output: {}, validation: { accepted: false, problems: ["unknown technique T9999"] } } as unknown as Analysis;
  serve({ "/ai/status": { available: false }, "/ai/analyses/alert/7": [rejected] });
  wrap(<AnalysisPanel subject="alert" id={7} />);
  expect(await screen.findByText("unknown technique T9999")).toBeInTheDocument();
  expect(screen.getByText(/was rejected, so it is not shown/)).toBeInTheDocument();
  // A viewer does not get the button.
  expect(screen.queryByRole("button", { name: "Run analysis" })).toBeNull();
});

it("covers loading, failure with retry, and data", async () => {
  const refetch = vi.fn();
  const base = { data: undefined, error: null, isPending: true, refetch };
  const { rerender } = render(<Async query={base}>{(d: string) => <p>{d}</p>}</Async>);
  expect(screen.getByRole("status")).toHaveTextContent("Loading");
  rerender(<Async query={{ ...base, isPending: false, error: new ApiError(500, "x", "The database is down") }}>{(d: string) => <p>{d}</p>}</Async>);
  expect(screen.getByRole("alert")).toHaveTextContent("The database is down");
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(refetch).toHaveBeenCalledOnce();
  rerender(<Async query={{ ...base, isPending: false, data: "ready" as never }}>{(d: string) => <p>{d}</p>}</Async>);
  expect(screen.getByText("ready")).toBeInTheDocument();
});

it("stops paging at both ends", () => {
  const { rerender } = render(<Pager page={1} pageSize={25} total={26} onPage={vi.fn()} />);
  expect(screen.getByRole("button", { name: /Previous/ })).toBeDisabled();
  expect(screen.getByRole("button", { name: /Next/ })).toBeEnabled();
  rerender(<Pager page={2} pageSize={25} total={26} onPage={vi.fn()} />);
  expect(screen.getByText("26 to 26 of 26")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Next/ })).toBeDisabled();
});

it("announces the sort direction and reverses it", async () => {
  const onSort = vi.fn();
  render(<table><thead><tr><SortTh id="severity" sort="severity" order="desc" onSort={onSort}>Severity</SortTh></tr></thead></table>);
  expect(screen.getByRole("columnheader")).toHaveAttribute("aria-sort", "descending");
  await userEvent.click(screen.getByRole("button"));
  expect(onSort).toHaveBeenCalledWith("severity", "asc");
});

it("offers the chart numbers as a table and says when there is nothing to show", async () => {
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  render(<><TimeChart label="Alerts" bucket="1 hour" points={[{ at: "2026-12-25T10:00:00Z", count: 3 }]} /><BarList items={[]} empty="No alerts here." /></>);
  await userEvent.click(screen.getByRole("button", { name: "Show table" }));
  expect(screen.getByRole("cell", { name: "3" })).toBeInTheDocument();
  expect(screen.getByText("No alerts here.")).toBeInTheDocument();
});
