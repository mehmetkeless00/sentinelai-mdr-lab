"use client";

import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import Link from "next/link";
import { SeverityBadge, Tag } from "@/components/badges";
import { BarList } from "@/components/charts";
import { FilterRow, RangeFilter } from "@/components/filters";
import { Async, DownloadButton, Empty, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, duration, utc, words } from "@/lib/format";
import { rangeParams, useUrlState } from "@/lib/hooks";
import type { Incident, Overview, Page } from "@/lib/types";

export default function ReportsPage() {
  const url = useUrlState();
  const params = () => query(rangeParams(url.get("range") || "7d", url.get("start"), url.get("end")));
  const overview = useQuery({ queryKey: ["overview", "report", url.text], queryFn: () => api<Overview>(`/metrics/overview${params()}`) });
  const incidents = useQuery({ queryKey: ["incidents", "report"], queryFn: () => api<Page<Incident>>("/incidents?page_size=25") });
  return (
    <>
      <PageHeader title="Reports" description="Reports are built from stored records, without a language model. Every number can be checked in the lists." action={<DownloadButton variant="primary" href={`/api/v1/reports/summary.md${params()}`}><Download aria-hidden /> Security summary</DownloadButton>} />
      <FilterRow><RangeFilter url={url} initial="7d" /></FilterRow>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Preview of the summary">
          <Async query={overview} rows={5}>{(o) => <dl className="grid grid-cols-[1fr_auto] gap-y-2">{([["Events", count(o.totals.events)], ["Alerts", count(o.totals.alerts)], ["Active alerts", count(o.totals.active_alerts)], ["Open incidents", count(o.totals.open_incidents)], ["Closed incidents", count(o.totals.closed_incidents)], ["Detection latency", duration(o.timing.detection_latency_seconds)], ["MTTR, to containment", duration(o.timing.mttr_seconds)]]).map(([k, v]) => <div key={k} className="contents"><dt className="text-ink-2">{k}</dt><dd className="tnum">{v}</dd></div>)}</dl>}</Async>
        </Panel>
        <Panel title="Incidents by status"><Async query={overview} rows={4}>{(o) => <BarList empty="No incidents in this period." items={Object.entries(o.incidents_by_status).map(([k, v]) => ({ key: k, label: words(k), value: v }))} />}</Async></Panel>
        <Panel title="Closed incidents by class"><Async query={overview} rows={4}>{(o) => <BarList empty="No incident was closed in this period." items={Object.entries(o.incidents_by_classification).map(([k, v]) => ({ key: k, label: words(k), value: v }))} />}</Async></Panel>
      </div>
      <Panel className="mt-4" bodyClass="p-0" title="Incident reports" note="Markdown with timeline, evidence, techniques, response steps and open questions">
        <Async query={incidents}>{(p) => p.items.length === 0 ? <Empty title="No incidents yet" /> : (
          <Table label="Incident reports"><thead><tr><Th>Incident</Th><Th>Severity</Th><Th>Status</Th><Th>Created (UTC)</Th><Th><span className="sr-only">Download</span></Th></tr></thead>
            <tbody>{p.items.map((i) => <tr key={i.id}><Td className="min-w-64"><Link href={`/incidents/${i.id}`} className="font-medium hover:underline">{i.title}</Link></Td><Td><SeverityBadge value={i.severity} /></Td><Td><Tag value={i.status} /></Td><Td className="whitespace-nowrap tnum text-ink-2">{utc(i.created_at)}</Td><Td><a href={`/api/v1/incidents/${i.id}/report.md`} className="inline-flex items-center gap-1 text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink"><Download className="size-4" aria-hidden /> Download<span className="sr-only"> report for incident {i.id}</span></a></Td></tr>)}</tbody></Table>
        )}</Async>
      </Panel>
    </>
  );
}
