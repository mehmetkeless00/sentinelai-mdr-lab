"use client";

import { keepPreviousData, useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { SEVERITY_ORDER, SeverityBadge, Tag } from "@/components/badges";
import { FilterRow, FilterSelect, RangeFilter, SearchBox } from "@/components/filters";
import { Async, Empty, PageHeader, Pager, Panel, SortTh, Table, Td, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { utc, words } from "@/lib/format";
import { rangeParams, useUrlState } from "@/lib/hooks";
import type { Incident, Page } from "@/lib/types";

const FLOW = ["open", "investigating", "containment_proposed", "contained", "eradication_proposed", "recovery", "closed"];

export default function IncidentsPage() {
  const url = useUrlState();
  const page = Math.max(1, Number(url.get("page")) || 1);
  const sort = url.get("sort") || "created_at";
  const order = url.get("order") || "desc";
  const status = url.get("status");
  const incidents = useQuery({
    queryKey: ["incidents", url.text],
    queryFn: ({ signal }) => api<Page<Incident>>(`/incidents${query({ q: url.get("q"), status: status === "active" ? FLOW.slice(0, -1) : status, severity: url.get("severity"), ...rangeParams(url.get("range"), url.get("start"), url.get("end")), sort, order, page, page_size: 25 })}`, { signal }),
    placeholderData: keepPreviousData, refetchInterval: 15_000,
  });
  const onSort = (s: string, o: string) => url.set({ sort: s, order: o });
  return (
    <>
      <PageHeader title="Incidents" description="Alerts that share users, hosts or addresses are grouped here for one investigation." />
      <FilterRow>
        <SearchBox url={url} label="Search incidents" placeholder="Title or assignee" />
        <FilterSelect url={url} name="status" label="Status" options={[["active", "Not closed"], ...FLOW]} />
        <FilterSelect url={url} name="severity" label="Severity" options={SEVERITY_ORDER} />
        <RangeFilter url={url} />
      </FilterRow>
      <Panel bodyClass="p-0">
        <Async query={incidents}>
          {(p) => p.items.length === 0 ? <Empty title="No incidents match">Escalate an alert, or run a scenario in the simulation lab.</Empty> : (
            <>
              <Table label="Incidents">
                <thead><tr><SortTh id="severity" {...{ sort, order, onSort }}>Severity</SortTh><Th>Incident</Th><Th>Alerts</Th><Th>Status</Th><Th>Assigned to</Th><SortTh id="created_at" {...{ sort, order, onSort }}>Created (UTC)</SortTh><SortTh id="updated_at" {...{ sort, order, onSort }}>Updated (UTC)</SortTh></tr></thead>
                <tbody>{p.items.map((i) => (
                  <tr key={i.id} className="hover:bg-raised/50">
                    <Td><SeverityBadge value={i.severity} /></Td>
                    <Td className="min-w-64"><Link href={`/incidents/${i.id}`} className="font-medium [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{i.title}</Link><span className="block text-[13px] text-ink-2">INC-{i.id}{i.classification && `, ${words(i.classification).toLowerCase()}`}, {i.created_by === "correlation-engine" || i.created_by === "system" ? "grouped automatically" : `created by ${i.created_by}`}</span></Td>
                    <Td className="tnum">{i.alert_count}</Td><Td><Tag value={i.status} /></Td><Td>{i.assigned_to ?? "Unassigned"}</Td>
                    <Td className="whitespace-nowrap tnum text-ink-2">{utc(i.created_at)}</Td><Td className="whitespace-nowrap tnum text-ink-2">{utc(i.updated_at)}</Td>
                  </tr>
                ))}</tbody>
              </Table>
              <Pager page={p.page} pageSize={p.page_size} total={p.total} onPage={(n) => url.set({ page: String(n) })} />
            </>
          )}
        </Async>
      </Panel>
    </>
  );
}
