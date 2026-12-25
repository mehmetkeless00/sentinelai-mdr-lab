"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { toast } from "sonner";
import { Confidence, SEVERITY_ORDER, SeverityBadge, StatusTag } from "@/components/badges";
import { FilterRow, FilterSelect, RangeFilter, SearchBox } from "@/components/filters";
import { useCan } from "@/components/session";
import { Async, Button, DownloadButton, Empty, PageHeader, Pager, Panel, SortTh, Table, Td, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { utc } from "@/lib/format";
import { rangeParams, useUrlState } from "@/lib/hooks";
import type { Alert, Page } from "@/lib/types";

export default function AlertsPage() {
  const url = useUrlState();
  const can = useCan("analyst");
  const router = useRouter();
  const client = useQueryClient();
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const page = Math.max(1, Number(url.get("page")) || 1);
  const sort = url.get("sort") || "last_event_at";
  const order = url.get("order") || "desc";
  const status = url.get("status");
  const filters = {
    q: url.get("q"), status: status === "active" ? ["new", "in_progress", "escalated"] : status, severity: url.get("severity"),
    disposition: url.get("disposition"), rule_id: url.get("rule_id"), technique: url.get("technique"),
    username: url.get("username"), hostname: url.get("hostname"), sort, order,
  };
  const range = () => rangeParams(url.get("range"), url.get("start"), url.get("end"));
  const alerts = useQuery({
    queryKey: ["alerts", url.text],
    queryFn: ({ signal }) => api<Page<Alert>>(`/alerts${query({ ...filters, ...range(), page, page_size: 25 })}`, { signal }),
    placeholderData: keepPreviousData, refetchInterval: 15_000,
  });
  const create = useMutation({
    mutationFn: (ids: number[]) => {
      const first = alerts.data?.items.find((a) => ids.includes(a.id));
      return api<{ id: number }>("/incidents", { method: "POST", body: { title: `Investigation: ${first?.title ?? "selected alerts"}`.slice(0, 255), alert_ids: ids } });
    },
    onSuccess: (incident) => { void client.invalidateQueries(); toast.success("Incident created"); router.push(`/incidents/${incident.id}`); },
  });
  const onSort = (s: string, o: string) => url.set({ sort: s, order: o });
  const toggle = (id: number) => setPicked((old) => { const next = new Set(old); if (!next.delete(id)) next.add(id); return next; });
  return (
    <>
      <PageHeader title="Alerts" description="Each alert is one rule that fired for one group of entities. Repeats update the open alert."
        action={<DownloadButton href={`/api/v1/alerts/export.csv${query({ ...filters, ...range() })}`}><Download aria-hidden /> Export CSV</DownloadButton>} />
      <FilterRow>
        <SearchBox url={url} label="Search alerts" placeholder="Title, user, host, IP or rule" />
        <FilterSelect url={url} name="status" label="Status" options={[["active", "Not resolved"], "new", "in_progress", "escalated", "resolved"]} />
        <FilterSelect url={url} name="severity" label="Severity" options={SEVERITY_ORDER} />
        <FilterSelect url={url} name="disposition" label="Verdict" options={["true_positive", "benign_true_positive", "false_positive"]} />
        <RangeFilter url={url} />
      </FilterRow>
      {(["rule_id", "technique", "username", "hostname"] as const).filter((k) => url.get(k)).map((k) => (
        <Button key={k} size="sm" className="mr-2 mb-3" onClick={() => url.set({ [k]: null })}>{k.replace("_id", "")}: {url.get(k)}, remove filter</Button>
      ))}
      {picked.size > 0 && (
        <div className="mb-3 flex items-center gap-3 rounded-md border border-accent/50 bg-accent/10 px-4 py-2" role="status">
          {picked.size} selected
          <Button size="sm" variant="primary" busy={create.isPending} onClick={() => create.mutate([...picked])}>Create incident</Button>
          <Button size="sm" variant="ghost" onClick={() => setPicked(new Set())}>Clear</Button>
        </div>
      )}
      <Panel bodyClass="p-0">
        <Async query={alerts}>
          {(p) => p.items.length === 0 ? <Empty title="No alerts match these filters">Change the filters, or run a scenario in the simulation lab.</Empty> : (
            <>
              <Table label="Alerts">
                <thead><tr>
                  {can && <Th><span className="sr-only">Select</span></Th>}
                  <SortTh id="severity" {...{ sort, order, onSort }}>Severity</SortTh><Th>Alert</Th><Th>User</Th><Th>Host</Th><Th>Source IP</Th>
                  <SortTh id="event_count" {...{ sort, order, onSort }}>Events</SortTh><SortTh id="confidence" {...{ sort, order, onSort }}>Confidence</SortTh>
                  <Th>Status</Th><SortTh id="last_event_at" {...{ sort, order, onSort }}>Last event (UTC)</SortTh>
                </tr></thead>
                <tbody>
                  {p.items.map((a) => (
                    <tr key={a.id} className="hover:bg-raised/50">
                      {can && <Td><input type="checkbox" className="size-4 accent-accent" aria-label={`Select alert ${a.id}`} checked={picked.has(a.id)} onChange={() => toggle(a.id)} /></Td>}
                      <Td><SeverityBadge value={a.severity} /></Td>
                      <Td className="min-w-64"><Link href={`/alerts/${a.id}`} className="font-medium [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{a.title}</Link><span className="block text-[13px] text-ink-2">{a.rule_id}, {a.assigned_to ?? "unassigned"}</span></Td>
                      <Td className="whitespace-nowrap">{a.username ?? "-"}</Td><Td className="whitespace-nowrap">{a.hostname ?? "-"}</Td><Td className="mono">{a.source_ip ?? "-"}</Td>
                      <Td className="tnum">{a.event_count}</Td><Td><Confidence value={a.confidence} /></Td>
                      <Td><StatusTag status={a.status} disposition={a.disposition} /></Td><Td className="whitespace-nowrap tnum text-ink-2">{utc(a.last_event_at)}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
              <Pager page={p.page} pageSize={p.page_size} total={p.total} onPage={(n) => url.set({ page: String(n) })} />
            </>
          )}
        </Async>
      </Panel>
    </>
  );
}
