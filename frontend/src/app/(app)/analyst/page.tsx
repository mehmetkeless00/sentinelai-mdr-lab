"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { EngineLabel } from "@/components/analysis";
import { useCan } from "@/components/session";
import { Async, Button, Empty, Facts, Failure, Field, Input, LinkButton, Loading, PageHeader, Panel } from "@/components/ui";
import { api } from "@/lib/api";
import { count } from "@/lib/format";
import type { AiStatus, Answer } from "@/lib/types";

const EXAMPLES = ["How do I triage a brute force alert?", "What is the difference between a false positive and a benign true positive?", "What does T1685 describe?", "When should I escalate an incident?"];
const KIND: Record<string, string> = { attack: "ATT&CK techniques", playbook: "Playbooks", guide: "Guides", rule: "Rule descriptions" };

export default function AnalystPage() {
  const [question, setQuestion] = useState("");
  const [llm, setLlm] = useState(false);
  const analyst = useCan("analyst");
  const status = useQuery({ queryKey: ["ai-status"], queryFn: () => api<AiStatus>("/ai/status") });
  const ask = useMutation({ mutationFn: (q: string) => api<Answer>("/ai/ask", { method: "POST", body: { question: q, use_llm: llm } }) });
  function submit(e: FormEvent) { e.preventDefault(); if (question.trim().length >= 3) ask.mutate(question.trim()); }
  const a = ask.data;
  return (
    <>
      <PageHeader title="AI analyst" description="Search the knowledge base with a question. It explains and cites; it cannot change alerts, close incidents or run actions." />
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="space-y-4">
          <Panel>
            <form onSubmit={submit} className="space-y-3">
              <Field label="Question">{(p) => <Input {...p} value={question} onChange={(e) => setQuestion(e.target.value)} minLength={3} maxLength={500} required />}</Field>
              <div className="flex flex-wrap items-center gap-4"><Button type="submit" variant="primary" busy={ask.isPending}>Ask</Button>
                <label className="flex items-center gap-2 text-ink-2"><input type="checkbox" className="size-4 accent-accent" checked={llm} disabled={!status.data?.available} onChange={(e) => setLlm(e.target.checked)} />{status.data?.available ? `Write the answer with ${status.data.model}` : "Local language model is off, passages are quoted instead"}</label></div>
            </form>
            {!a && !ask.isPending && <div className="mt-4 flex flex-wrap gap-2">{EXAMPLES.map((x) => <Button key={x} size="sm" className="h-auto min-h-8 max-w-full shrink py-1 text-left whitespace-normal" onClick={() => { setQuestion(x); ask.mutate(x); }}>{x}</Button>)}</div>}
          </Panel>
          {ask.isPending && <Panel><Loading rows={4} /></Panel>}
          {ask.error && !ask.isPending && <Panel><Failure error={ask.error} /></Panel>}
          {a && !ask.isPending && (
            <Panel title={a.question}>
              <div className="space-y-4">
                {a.engine === "llm" ? <><EngineLabel engine="llm" model={a.model} /><p className="whitespace-pre-wrap">{a.answer}</p></> : <p className="text-ink-2">{a.notice}</p>}
                {a.problems.length > 0 && <div className="rounded-md border border-high/50 px-3 py-2"><p>The model answer was rejected and is not shown.</p><ul className="list-disc pl-4 text-[13px] text-ink-2">{a.problems.map((p) => <li key={p}>{p}</li>)}</ul></div>}
                {a.passages.length === 0 ? <Empty title="Nothing found">Try the name of a technique, a log source or a playbook.</Empty> : (
                  <ol className="space-y-4">{a.passages.map((p, i) => (
                    <li key={p.chunk_id} className="border-t border-line pt-3"><p className="font-medium">[{i + 1}] {p.url ? <a href={p.url} target="_blank" rel="noreferrer" className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">{p.title}</a> : p.title}{p.section && <span className="font-normal text-ink-2">, {p.section}</span>}</p>
                      <p className="mt-1 whitespace-pre-wrap [overflow-wrap:anywhere]">{p.text}</p><p className="mt-1 text-[13px] text-ink-3">{p.source}, match score {p.score.toFixed(1)}</p></li>
                  ))}</ol>
                )}
              </div>
            </Panel>
          )}
        </div>
        <div className="space-y-4">
          <Panel title="Status"><Async query={status} rows={3}>{(s) => <Facts items={[["Language model", s.available ? s.model : s.provider === "none" ? "Off (default)" : `${s.model}, not reachable`], ["Search", s.retrieval === "bm25" ? "BM25 keyword ranking" : "BM25 and embeddings"], ...Object.entries(s.knowledge.documents_by_kind).map(([k, n]) => [KIND[k] ?? k, count(n)] as [string, string])]} />}</Async></Panel>
          <Panel title="Analyse an alert or incident"><p className="text-ink-2">Open it and choose the Analysis tab. The result separates facts from hypotheses and lists missing evidence.{!analyst && " An analyst starts the analysis."}</p><LinkButton href="/alerts" size="sm" className="mt-3">Choose an alert</LinkButton></Panel>
        </div>
      </div>
    </>
  );
}
