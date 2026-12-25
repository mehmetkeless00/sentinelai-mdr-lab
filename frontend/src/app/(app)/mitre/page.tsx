"use client";

import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import Link from "next/link";
import { SeverityBadge, Tag } from "@/components/badges";
import { Async, Dialog, PageHeader, Panel } from "@/components/ui";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { count, words } from "@/lib/format";
import { useUrlState } from "@/lib/hooks";
import type { Matrix, TechniqueDetail } from "@/lib/types";

function TechniqueBody({ t }: { t: TechniqueDetail }) {
  return (
    <div className="space-y-4">
      <p className="text-ink-2">Tactics: {t.tactics.map((x) => words(x)).join(", ")}</p>
      <p className="max-h-56 overflow-y-auto whitespace-pre-wrap">{t.description}</p>
      <a href={t.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">Official page <ExternalLink className="size-3.5" aria-hidden /></a>
      <div><h3 className="mb-1 font-semibold">Rules</h3>{t.rules.length ? <ul className="space-y-1">{t.rules.map((r) => <li key={r.rule_id}><Link href={`/rules/${r.rule_id}`} className="hover:underline">{r.rule_id}, {r.name}</Link></li>)}</ul> : <p className="text-ink-2">No rule in this lab maps to this technique.</p>}</div>
      <div><h3 className="mb-1 font-semibold">Latest alerts</h3>{t.alerts.length ? <ul className="space-y-1.5">{t.alerts.map((a) => <li key={a.id} className="flex justify-between gap-3"><Link href={`/alerts/${a.id}`} className="hover:underline">{a.title}</Link><SeverityBadge value={a.severity} /></li>)}</ul> : <p className="text-ink-2">None.</p>}</div>
      {t.incidents.length > 0 && <div><h3 className="mb-1 font-semibold">Incidents</h3><ul className="space-y-1.5">{t.incidents.map((i) => <li key={i.id} className="flex justify-between gap-3"><Link href={`/incidents/${i.id}`} className="hover:underline">{i.title}</Link><Tag value={i.status} /></li>)}</ul></div>}
    </div>
  );
}

export default function MitrePage() {
  const url = useUrlState();
  const selected = url.get("technique");
  const matrix = useQuery({ queryKey: ["matrix"], queryFn: () => api<Matrix>("/mitre/matrix") });
  const technique = useQuery({ queryKey: ["technique", selected], queryFn: () => api<TechniqueDetail>(`/mitre/techniques/${encodeURIComponent(selected)}`), enabled: Boolean(selected) });
  return (
    <>
      <PageHeader title="MITRE ATT&CK matrix" description="Techniques that at least one rule in this lab maps to." />
      <Async query={matrix} rows={8}>
        {(m) => (
          <div className="space-y-4">
            <Panel>
              <p><strong className="font-semibold tnum">{m.summary.covered_techniques}</strong> of {count(m.summary.total_techniques)} techniques and sub-techniques have a rule, in <strong className="font-semibold tnum">{m.summary.covered_tactics}</strong> of {m.summary.total_tactics} tactics.</p>
              <p className="mt-1 max-w-4xl text-ink-2">{m.disclaimer}</p>
            </Panel>
            <div className="overflow-x-auto pb-2" tabIndex={0} role="region" aria-label="ATT&CK matrix">
              <div className="grid min-w-max auto-cols-[176px] grid-flow-col gap-2">
                {m.tactics.map((t) => (
                  <section key={t.id} aria-label={t.name}>
                    <h2 className="flex h-16 flex-col justify-end pb-2 leading-tight font-semibold">{t.name}<span className="text-[13px] font-normal text-ink-2 tnum">{t.techniques.length} of {t.technique_total}</span></h2>
                    <div className="space-y-1.5">
                      {t.techniques.length === 0 && <p className="rounded-md border border-dashed border-line-strong px-3 py-3 text-[13px] text-ink-3">No rule</p>}
                      {t.techniques.map((x) => (
                        <button key={x.id} type="button" onClick={() => url.set({ technique: x.id })} className={cn("block w-full rounded-md border px-3 py-2 text-left hover:border-accent", x.alert_count ? "border-accent/50 bg-accent/15" : "border-line-strong bg-panel")}>
                          <code className="text-ink-2">{x.id}</code><span className="block leading-snug">{x.name}</span>
                          <span className="mt-1 block text-[13px] text-ink-2 tnum">{x.enabled_rules ? `${x.enabled_rules} ${x.enabled_rules === 1 ? "rule" : "rules"}` : "Rules disabled"}, {x.alert_count} {x.alert_count === 1 ? "alert" : "alerts"}</span>
                        </button>
                      ))}
                    </div>
                  </section>
                ))}
              </div>
            </div>
            <p className="text-[13px] text-ink-3">Blue cells have alerts. ATT&amp;CK version {m.attack.version}. {m.attack.notice} <a href={m.attack.terms_url} target="_blank" rel="noreferrer" className="underline">Terms of use</a></p>
          </div>
        )}
      </Async>
      <Dialog open={Boolean(selected)} onOpenChange={(o) => { if (!o) url.set({ technique: null }); }} title={technique.data ? `${technique.data.id} ${technique.data.name}` : selected}>
        <Async query={technique}>{(t) => <TechniqueBody t={t} />}</Async>
      </Dialog>
    </>
  );
}
