"use client";

import { useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { EventDialog } from "@/components/domain";
import { FilterRow, FilterSelect, RangeFilter } from "@/components/filters";
import { Timeline } from "@/components/timeline";
import { Async, Button, Empty, Field, Input, PageHeader, Panel, Select } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, words } from "@/lib/format";
import { rangeParams, useUrlState } from "@/lib/hooks";
import type { Alert, EventPage, Overview, Page, TimelineItem } from "@/lib/types";

const KINDS = ["hostname", "username", "ip"] as const;
const LIMIT = 200;

export default function TimelinePage() {
  const url = useUrlState();
  const kind = (KINDS as readonly string[]).includes(url.get("kind")) ? url.get("kind") : "hostname";
  const value = url.get("value");
  const only = url.get("only");
  const [event, setEvent] = useState<number | null>(null);
  const suggestions = useQuery({ queryKey: ["overview", "suggest"], queryFn: () => api<Overview>("/metrics/overview"), enabled: !value });
  const items = useQuery({
    queryKey: ["timeline", kind, value, url.get("range"), url.get("start"), url.get("end")],
    enabled: Boolean(value),
    queryFn: async () => {
      const range = rangeParams(url.get("range"), url.get("start"), url.get("end"));
      const [events, alerts] = await Promise.all([
        api<EventPage>(`/events${query({ [kind]: value, ...range, order: "desc", limit: LIMIT })}`),
        api<Page<Alert>>(`/alerts${query({ ...(kind === "ip" ? { q: value } : { [kind]: value }), ...range, sort: "last_event_at", order: "desc", page_size: 100 })}`),
      ]);
      const list: TimelineItem[] = [
        ...events.items.map((e) => ({ at: e.timestamp, kind: "event" as const, title: e.message, detail: [words(e.source_type), e.username, e.hostname, e.source_ip].filter(Boolean).join(", "), ref_id: e.id, severity: e.severity })),
        ...alerts.items.map((a) => ({ at: a.last_event_at, kind: "alert" as const, title: a.title, detail: `${a.rule_id}, ${words(a.disposition ?? a.status).toLowerCase()}`, ref_id: a.id, severity: a.severity })),
      ];
      return { items: list.sort((a, b) => a.at.localeCompare(b.at)), events: events.total, alerts: alerts.total, cut: events.next_cursor !== null };
    },
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    url.set({ kind: String(data.get("kind")), value: String(data.get("value")).trim() });
  }
  return (
    <>
      <PageHeader title="Investigation timeline" description="Everything one host, user or address did, with alerts placed between the raw events, oldest first." />
      <form key={`${kind}:${value}`} onSubmit={submit} className="mb-3 flex flex-wrap items-end gap-3">
        <div className="w-36"><Field label="Entity">{(p) => <Select {...p} name="kind" defaultValue={kind}><option value="hostname">Host</option><option value="username">User</option><option value="ip">IP address</option></Select>}</Field></div>
        <div className="min-w-56 flex-1 sm:max-w-sm"><Field label="Exact value">{(p) => <Input {...p} name="value" defaultValue={value} required maxLength={255} placeholder="For example wks-014" />}</Field></div>
        <Button type="submit" variant="primary">Show timeline</Button>
      </form>
      {value && <FilterRow><RangeFilter url={url} /><FilterSelect url={url} name="only" label="Show" all="Events and alerts" options={[["alert", "Alerts only"], ["event", "Events only"]]} /></FilterRow>}
      <Panel>
        {!value ? (
          <Empty title="Choose a host, user or address">
            <p>These had alerts in the last 7 days:</p>
            <div className="mt-3 flex flex-wrap justify-center gap-2">
              {suggestions.data?.top_assets.map((a) => <Button key={a.hostname} size="sm" onClick={() => url.set({ kind: "hostname", value: a.hostname })}>{a.hostname}</Button>)}
              {suggestions.data?.top_users.map((u) => <Button key={u.username} size="sm" onClick={() => url.set({ kind: "username", value: u.username })}>{u.username}</Button>)}
            </div>
          </Empty>
        ) : (
          <Async query={items}>
            {(d) => {
              const shown = d.items.filter((i) => !only || i.kind === only);
              return shown.length === 0 ? <Empty title={`Nothing found for ${value}`}>Check the spelling and the time range.</Empty> : (
                <><p className="mb-4 text-ink-2">{count(d.events)} events and {count(d.alerts)} alerts.{d.cut && ` Only the newest ${LIMIT} events are shown. Choose a shorter time range to see the rest.`}</p><Timeline items={shown} onEvent={setEvent} /></>
              );
            }}
          </Async>
        )}
      </Panel>
      <EventDialog id={event} onClose={() => setEvent(null)} />
    </>
  );
}
