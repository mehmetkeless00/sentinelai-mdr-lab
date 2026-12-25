"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { utc } from "@/lib/format";
import type { AiStatus, Analysis, Citation, Statement } from "@/lib/types";
import { useCan } from "./session";
import { Async, Button, Empty } from "./ui";

const Section = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <section><h3 className="mb-1 font-semibold">{title}</h3>{children}</section>
);
const Bullets = ({ items }: { items: string[] }) =>
  items.length ? <ul className="list-disc space-y-1 pl-4">{items.map((i) => <li key={i}>{i}</li>)}</ul> : <p className="text-ink-2">None.</p>;
const Statements = ({ items }: { items: Statement[] }) =>
  items.length ? <ul className="list-disc space-y-1 pl-4">{items.map((s) => <li key={s.text}>{s.text}{s.evidence.length > 0 && <span className="text-ink-2"> [{s.evidence.join(", ")}]</span>}</li>)}</ul> : <p className="text-ink-2">None.</p>;

export function Citations({ items }: { items: Citation[] }) {
  return <ul className="space-y-1 text-ink-2">{items.map((c) => <li key={c.chunk_id}>{c.url ? <a href={c.url} target="_blank" rel="noreferrer" className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">{c.title}</a> : c.title}{c.section && `, ${c.section}`} ({c.source})</li>)}</ul>;
}

/** The first line always says what wrote the text, so AI output is never mistaken for a rule result. */
export function EngineLabel({ engine, model }: { engine: string; model: string | null }) {
  const ai = engine === "llm";
  return (
    <p className={cn("rounded-md border px-3 py-2", ai ? "border-dashed border-medium/70" : "border-line-strong bg-page")}>
      <strong className="font-semibold">{ai ? `Written by a local language model (${model ?? "unknown"})` : "Rule-based analysis, no language model used"}</strong>
      <span className="block text-[13px] text-ink-2">{ai ? "It can be wrong. Its evidence and technique IDs were checked, its wording was not. A person decides." : "Built from the stored evidence, the rule and the playbooks."}</span>
    </p>
  );
}

function Result({ a }: { a: Analysis }) {
  if (a.engine === "llm" && !a.validation.accepted) {
    return (
      <div className="rounded-md border border-high/50 px-3 py-2">
        <p>The output of the local language model ({a.model}) was rejected, so it is not shown. The rule-based result is above.</p>
        <ul className="mt-1 list-disc pl-4 text-[13px] text-ink-2">{a.validation.problems.map((p) => <li key={p}>{p}</li>)}</ul>
      </div>
    );
  }
  const o = a.output;
  return (
    <div className="space-y-5">
      <EngineLabel engine={a.engine} model={a.model} />
      <Section title="Summary"><p>{o.summary}</p></Section>
      <Section title="For management"><p>{o.executive_summary}</p></Section>
      <div className="grid gap-5 md:grid-cols-2">
        <Section title="Observed facts"><Statements items={o.observed_facts} /></Section>
        <Section title="Hypotheses, not proven"><Statements items={o.hypotheses} /></Section>
        <Section title="Investigate next"><Bullets items={o.investigation_steps} /></Section>
        <Section title="Response to consider"><Bullets items={o.response_recommendations} /></Section>
        <Section title="Could be harmless if"><Bullets items={o.false_positive_considerations} /></Section>
        <Section title="Missing evidence"><Bullets items={o.missing_evidence} /></Section>
        <Section title="Severity"><p>{o.severity_assessment}</p></Section>
        <Section title="Confidence"><p>{o.confidence_assessment}</p></Section>
      </div>
      <details><summary className="cursor-pointer text-ink-2">Evidence references ({o.evidence_references.length})</summary>
        <ul className="mt-2 space-y-1">{o.evidence_references.map((e) => <li key={e.id} className="[overflow-wrap:anywhere]"><strong>{e.id}</strong> <span className="text-ink-2 tnum">{utc(e.timestamp)}</span> {e.message}</li>)}</ul></details>
      <Section title="Sources"><Citations items={o.citations} /></Section>
      <Section title="Limits"><Bullets items={o.limitations} /></Section>
      <p className="text-[13px] text-ink-3">Requested by {a.requested_by}, {utc(a.created_at)}, {a.duration_ms} ms</p>
    </div>
  );
}

export function AnalysisPanel({ subject, id }: { subject: "alert" | "incident"; id: number }) {
  const can = useCan("analyst");
  const client = useQueryClient();
  const [llm, setLlm] = useState(false);
  const status = useQuery({ queryKey: ["ai-status"], queryFn: () => api<AiStatus>("/ai/status"), staleTime: 60_000 });
  const key = ["analyses", subject, id];
  const list = useQuery({ queryKey: key, queryFn: () => api<Analysis[]>(`/ai/analyses/${subject}/${id}`) });
  const run = useMutation({
    mutationFn: () => api<Analysis[]>("/ai/analyses", { method: "POST", body: { subject_type: subject, subject_id: id, use_llm: llm } }),
    onSuccess: () => void client.invalidateQueries({ queryKey: key }),
  });
  return (
    <div className="space-y-4">
      {can && (
        <div className="flex flex-wrap items-center gap-4">
          <Button variant="primary" size="sm" busy={run.isPending} onClick={() => run.mutate()}>Run analysis</Button>
          <label className="flex items-center gap-2 text-ink-2"><input type="checkbox" className="size-4 accent-accent" checked={llm} disabled={!status.data?.available} onChange={(e) => setLlm(e.target.checked)} />
            {status.data?.available ? `Use the local model ${status.data.model}` : "Local language model is off"}</label>
        </div>
      )}
      <Async query={list} rows={4}>{(items) => items.length ? <div className="space-y-8">{items.map((a) => <Result key={a.id} a={a} />)}</div> : <Empty title="No analysis yet">{can ? "Run it to get the facts, open questions and next steps in one place." : "An analyst can create one."}</Empty>}</Async>
    </div>
  );
}
