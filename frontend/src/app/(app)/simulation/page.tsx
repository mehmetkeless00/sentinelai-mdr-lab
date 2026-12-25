"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, Play } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { Tag } from "@/components/badges";
import { AlertList } from "@/components/domain";
import { useCan } from "@/components/session";
import { Async, Button, Field, Input, LinkButton, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { count, utc, words } from "@/lib/format";
import { useUrlState } from "@/lib/hooks";
import type { Run, RunDetail, Scenario } from "@/lib/types";

function Result({ id, scenario }: { id: number; scenario?: Scenario }) {
  const client = useQueryClient();
  const run = useQuery({
    queryKey: ["run", id],
    queryFn: async () => {
      const r = await api<RunDetail>(`/simulations/${id}`);
      if (r.state !== "processing") void client.invalidateQueries({ queryKey: ["runs"] });
      return r;
    },
    refetchInterval: (q) => (q.state.data?.state === "processing" ? 700 : false),
  });
  return (
    <Panel title={`Run ${id}`} action={<LinkButton size="sm" href={`/events?run=${id}`}>Show its events</LinkButton>}>
      <Async query={run} rows={4}>
        {(r) => (
          <div className="space-y-4" role="status">
            {r.state === "processing" && <p>Events are stored. The detection worker is evaluating {count(r.event_count)} events.</p>}
            {r.state === "failed" && <p className="text-high">Processing failed. See the API log for the error.</p>}
            {r.state === "done" && (
              <>
                <p className="flex gap-2">{r.matches_expectation ? <CircleCheck className="mt-0.5 size-4 shrink-0 text-good" aria-hidden /> : <CircleAlert className="mt-0.5 size-4 shrink-0 text-high" aria-hidden />}
                  <span>{r.matches_expectation ? "The result matches the expectation written for this scenario." : "The result differs from the expectation."}
                    {r.missing_rules.length > 0 && ` Missing: ${r.missing_rules.join(", ")}.`}{r.unexpected_rules.length > 0 && ` Not expected: ${r.unexpected_rules.join(", ")}.`}</span></p>
                <AlertList alerts={r.alerts} empty="No alert, as a normal day should be." />
                {r.incident_ids.length > 0 && <div className="flex flex-wrap gap-2">{r.incident_ids.map((i) => <LinkButton key={i} href={`/incidents/${i}`} variant="primary" size="sm">Open incident {i}</LinkButton>)}</div>}
                {scenario && <p className="text-ink-2">Suggested verdict: {scenario.suggested_verdict} Decide for yourself first.</p>}
              </>
            )}
          </div>
        )}
      </Async>
    </Panel>
  );
}

export default function SimulationPage() {
  const url = useUrlState();
  const can = useCan("analyst");
  const client = useQueryClient();
  const [seed, setSeed] = useState("");
  const scenarios = useQuery({ queryKey: ["scenarios"], queryFn: () => api<Scenario[]>("/simulations/scenarios"), staleTime: Infinity });
  const runs = useQuery({ queryKey: ["runs"], queryFn: () => api<Run[]>("/simulations?limit=10") });
  const start = useMutation({
    mutationFn: (id: string) => api<Run>("/simulations", { method: "POST", body: { scenario_id: id, ...(seed ? { seed: Number(seed) } : {}) } }),
    onSuccess: (r) => { url.set({ run: String(r.id) }); void client.invalidateQueries({ queryKey: ["runs"] }); },
  });
  const current = Number(url.get("run")) || null;
  const name = (id: string) => scenarios.data?.find((s) => s.id === id)?.name ?? words(id);
  const currentScenario = scenarios.data?.find((s) => s.id === runs.data?.find((r) => r.id === current)?.scenario_id);
  return (
    <>
      <PageHeader title="Simulation lab" description="Each scenario writes synthetic log records and sends them through the same pipeline as uploaded logs. No attack is carried out."
        action={can && <div className="w-56"><Field label="Seed, optional">{(p) => <Input {...p} type="number" min={0} max={2147483647} value={seed} onChange={(e) => setSeed(e.target.value)} placeholder="Same seed, same logs" />}</Field></div>} />
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)]">
        <Panel title="Scenarios" bodyClass="p-0">
          {!scenarios.data && <div className="p-4"><Async query={scenarios}>{() => null}</Async></div>}
          <ul className="divide-y divide-line/60">
            {scenarios.data?.map((s) => (
              <li key={s.id} className={cn("flex flex-wrap items-start justify-between gap-3 px-4 py-3.5", currentScenario?.id === s.id && "bg-raised/60")}>
                <div className="min-w-0 flex-1 basis-72"><h3 className="font-semibold">{s.name}</h3><p className="text-ink-2">{s.description}</p>
                  <p className="mt-1 text-[13px] text-ink-2">Expected: {s.expected_outcome}</p>
                  <p className="mt-1.5 flex flex-wrap gap-1.5">{s.expected_rules.map((r) => <Link key={r} href={`/rules/${r}`}><Tag value={r} label={r} className="hover:border-accent" /></Link>)}</p></div>
                {can && <Button onClick={() => start.mutate(s.id)} busy={start.isPending && start.variables === s.id} disabled={start.isPending} aria-label={`Run ${s.name}`}><Play aria-hidden /> Run</Button>}
              </li>
            ))}
          </ul>
        </Panel>
        <div className="space-y-4 xl:sticky xl:top-5">
          {current ? <Result key={current} id={current} scenario={currentScenario} /> : <Panel title="Result"><p className="text-ink-2">{can ? "Run a scenario to see which rules fire and whether that was expected." : "Choose an earlier run below."}</p></Panel>}
          <Panel title="Earlier runs" bodyClass="p-0"><Async query={runs} rows={3}>{(list) => list.length === 0 ? <p className="p-4 text-ink-2">No runs yet.</p> : (
            <Table label="Simulation runs"><thead><tr><Th>Scenario</Th><Th>Seed</Th><Th className="text-right">Events</Th><Th>Time (UTC)</Th></tr></thead><tbody>{list.map((r) => <tr key={r.id} className="hover:bg-raised/50"><Td><button type="button" className="text-left hover:text-accent-ink hover:underline" onClick={() => url.set({ run: String(r.id) })}>{name(r.scenario_id)}</button></Td><Td className="tnum">{r.seed}</Td><Td className="text-right tnum">{r.event_count}</Td><Td className="whitespace-nowrap tnum text-ink-2">{utc(r.created_at)}</Td></tr>)}</tbody></Table>
          )}</Async></Panel>
        </div>
      </div>
    </>
  );
}
