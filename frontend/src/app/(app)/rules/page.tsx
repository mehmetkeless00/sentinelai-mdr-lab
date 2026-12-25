"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { SEVERITY_ORDER, SeverityBadge, Tag } from "@/components/badges";
import { FilterRow, FilterSelect, SearchBox } from "@/components/filters";
import { Async, Empty, PageHeader, Panel, Table, Td, Th } from "@/components/ui";
import { api } from "@/lib/api";
import { words } from "@/lib/format";
import { useUrlState } from "@/lib/hooks";
import type { Rule } from "@/lib/types";

export default function RulesPage() {
  const url = useUrlState();
  const rules = useQuery({ queryKey: ["rules"], queryFn: () => api<Rule[]>("/rules") });
  const q = url.get("q").toLowerCase();
  return (
    <>
      <PageHeader title="Detection rules" description="Rules are YAML files with a fixed set of operators. No rule can run code." />
      <FilterRow>
        <SearchBox url={url} label="Search rules" placeholder="Name, rule or technique ID" />
        <FilterSelect url={url} name="type" label="Type" options={["match", "event_count", "value_count", "value_sum", "sequence", "first_seen"]} />
        <FilterSelect url={url} name="severity" label="Severity" options={SEVERITY_ORDER} />
      </FilterRow>
      <Panel bodyClass="p-0">
        <Async query={rules}>
          {(all) => {
            const list = all.filter((r) => (!q || `${r.name} ${r.rule_id} ${r.definition.mitre.map((m) => m.technique).join(" ")}`.toLowerCase().includes(q)) && (!url.get("type") || r.rule_type === url.get("type")) && (!url.get("severity") || r.severity === url.get("severity")));
            return list.length === 0 ? <Empty title="No rules match" /> : (
              <Table label="Detection rules">
                <thead><tr><Th>Rule</Th><Th>Type</Th><Th>Severity</Th><Th>Techniques</Th><Th className="text-right">Alerts</Th><Th>False positives</Th><Th>State</Th></tr></thead>
                <tbody>{list.map((r) => (
                  <tr key={r.rule_id} className="hover:bg-raised/50">
                    <Td className="min-w-64"><Link href={`/rules/${r.rule_id}`} className="font-medium hover:text-accent-ink hover:underline">{r.name}</Link><span className="block text-[13px] text-ink-2">{r.rule_id}, version {r.version}</span></Td>
                    <Td className="whitespace-nowrap">{words(r.rule_type)}</Td><Td><SeverityBadge value={r.severity} /></Td>
                    <Td className="mono">{[...new Set(r.definition.mitre.map((m) => m.technique))].join(", ")}</Td>
                    <Td className="text-right tnum"><Link className="hover:underline" href={`/alerts?rule_id=${r.rule_id}`}>{r.alert_count}</Link></Td>
                    <Td className="tnum whitespace-nowrap">{r.resolved ? `${r.false_positives} of ${r.resolved} closed` : <span className="text-ink-3">None closed yet</span>}</Td>
                    <Td><Tag value={r.enabled ? "enabled" : "disabled"} /></Td>
                  </tr>
                ))}</tbody>
              </Table>
            );
          }}
        </Async>
      </Panel>
    </>
  );
}
