"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import Link from "next/link";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { bytes, utc, words } from "@/lib/format";
import type { Alert, Audit, EventDetail, IndicatorHit, Note, SecurityEvent, Technique } from "@/lib/types";
import { SeverityBadge, StatusTag, Tag } from "./badges";
import { useCan } from "./session";
import { Async, Button, Dialog, Empty, Facts, Field, Table, Td, Textarea, Th } from "./ui";

export const Simulated = () => <Tag value="simulated" label="Simulated data" />;

export function show(value: unknown): string {
  if (value === null || value === undefined) return "not set";
  if (Array.isArray(value)) return value.map(show).join(", ");
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

export function EventDialog({ id, onClose }: { id: number | null; onClose: () => void }) {
  const event = useQuery({ queryKey: ["event", id], queryFn: () => api<EventDetail>(`/events/${id}`), enabled: id !== null });
  return (
    <Dialog open={id !== null} onOpenChange={(open) => { if (!open) onClose(); }} title={`Event ${id ?? ""}`}>
      <Async query={event}>
        {(e) => (
          <div className="space-y-4">
            <p className="[overflow-wrap:anywhere]">{e.message}</p>
            <Facts items={([
              ["Event time", utc(e.timestamp)], ["Received", utc(e.received_at)], ["Source", words(e.source_type)],
              ["Action", `${words(e.event_category)} / ${words(e.event_action)}`], ["Outcome", words(e.event_outcome)],
              ["User", e.username], ["Host", e.hostname],
              ["Source IP", e.source_ip && `${e.source_ip}${e.source_port ? `:${e.source_port}` : ""}`],
              ["Destination IP", e.destination_ip && `${e.destination_ip}${e.destination_port ? `:${e.destination_port}` : ""}`],
              ["Process", e.process_name], ["Parent process", e.parent_process],
              ["Command line", e.command_line && <code>{e.command_line}</code>], ["Domain", e.domain], ["URL", e.url],
              ["File hash", e.file_hash && <code>{e.file_hash}</code>], ["Bytes out", e.bytes_out === null ? null : bytes(e.bytes_out)],
            ] as [string, React.ReactNode][]).filter(([, v]) => v !== null && v !== "")} />
            {e.indicators.length > 0 && <Indicators items={e.indicators} />}
            {e.alert_ids.length > 0 && (
              <p>Evidence in: {e.alert_ids.map((a) => <Link key={a} href={`/alerts/${a}`} className="mr-2 text-accent-ink underline">alert {a}</Link>)}</p>
            )}
            {(["attributes", "raw_event"] as const).map((k) => (
              <details key={k} open={k === "raw_event"}>
                <summary className="cursor-pointer text-ink-2">{k === "attributes" ? "Derived and extra fields" : "Original record"}</summary>
                <pre className="mono mt-2 max-h-64 overflow-auto rounded-md bg-page p-3 whitespace-pre-wrap [overflow-wrap:anywhere]">{JSON.stringify(e[k], null, 2)}</pre>
              </details>
            ))}
          </div>
        )}
      </Async>
    </Dialog>
  );
}

export function EventTable({ events, empty = "No events match." }: { events: SecurityEvent[]; empty?: string }) {
  const [selected, setSelected] = useState<number | null>(null);
  if (!events.length) return <Empty title={empty} />;
  return (
    <>
      <Table label="Events">
        <thead><tr><Th>Time (UTC)</Th><Th>Event</Th><Th>User</Th><Th>Host</Th><Th>Address</Th><Th>Source</Th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id} className="hover:bg-raised/50">
              <Td className="whitespace-nowrap tnum text-ink-2">{utc(e.timestamp)}</Td>
              <Td className="min-w-72">
                <button type="button" onClick={() => setSelected(e.id)} className="line-clamp-2 text-left [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{e.message}</button>
              </Td>
              <Td className="whitespace-nowrap">{e.username ?? "-"}</Td><Td className="whitespace-nowrap">{e.hostname ?? "-"}</Td>
              <Td className="mono whitespace-nowrap">{e.source_ip ?? "-"}{e.destination_ip && <span className="block text-ink-2">to {e.destination_ip}</span>}</Td>
              <Td className="whitespace-nowrap text-ink-2">{words(e.source_type)}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
      <EventDialog id={selected} onClose={() => setSelected(null)} />
    </>
  );
}

export function AlertList({ alerts, empty = "No alerts." }: { alerts: Alert[]; empty?: string }) {
  if (!alerts.length) return <p className="py-3 text-ink-2">{empty}</p>;
  return (
    <ul className="divide-y divide-line/60">
      {alerts.map((a) => (
        <li key={a.id} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-2.5 first:pt-0 last:pb-0">
          <div className="min-w-0">
            <Link href={`/alerts/${a.id}`} className="font-medium [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{a.title}</Link>
            <p className="text-[13px] text-ink-2 tnum">{utc(a.last_event_at)}, {a.rule_id}</p>
          </div>
          <div className="flex items-center gap-3"><SeverityBadge value={a.severity} /><StatusTag status={a.status} disposition={a.disposition} /></div>
        </li>
      ))}
    </ul>
  );
}

export function Techniques({ items }: { items: Technique[] }) {
  if (!items.length) return <p className="text-ink-2">No technique mapped.</p>;
  return (
    <ul className="space-y-3">
      {items.map((t) => (
        <li key={`${t.id}-${t.tactic}`}>
          <p className="font-medium"><Link href={`/mitre?technique=${t.id}`} className="hover:text-accent-ink hover:underline"><code>{t.id}</code> {t.name}</Link></p>
          <p className="text-[13px] text-ink-2">Tactic: {words(t.tactic)}</p>
          <a href={t.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[13px] text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">MITRE ATT&amp;CK page <ExternalLink className="size-3" aria-hidden /></a>
        </li>
      ))}
    </ul>
  );
}

export function Indicators({ items }: { items: IndicatorHit[] }) {
  if (!items.length) return <p className="text-ink-2">No known indicator matched. That does not prove the activity is safe.</p>;
  return (
    <ul className="space-y-2.5">
      {items.map((i) => (
        <li key={`${i.id}-${i.field}`}>
          <div className="flex flex-wrap items-center gap-2"><code className="[overflow-wrap:anywhere]">{i.value}</code><Tag value={i.reputation} /></div>
          <p className="text-[13px] text-ink-2">{words(i.type)} in {words(i.field).toLowerCase()}, confidence {i.confidence}, {i.source}</p>
        </li>
      ))}
    </ul>
  );
}

export function Notes({ notes, path, queryKey }: { notes: Note[]; path: string; queryKey: unknown[] }) {
  const can = useCan("analyst");
  const client = useQueryClient();
  const [body, setBody] = useState("");
  const add = useMutation({
    mutationFn: () => api(path, { method: "POST", body: { body } }),
    onSuccess: () => { setBody(""); toast.success("Note added"); void client.invalidateQueries({ queryKey }); },
  });
  function submit(e: FormEvent) { e.preventDefault(); if (body.trim()) add.mutate(); }
  return (
    <div className="space-y-4">
      {notes.length === 0 && <p className="text-ink-2">No notes yet.</p>}
      <ul className="space-y-3">
        {notes.map((n) => (
          <li key={n.id}>
            <p className="text-[13px] text-ink-2"><span className="font-medium text-ink">{n.author}</span>, {utc(n.created_at)}</p>
            <p className="whitespace-pre-wrap [overflow-wrap:anywhere]">{n.body}</p>
          </li>
        ))}
      </ul>
      {can && (
        <form onSubmit={submit} className="space-y-2">
          <Field label="Add a note">{(p) => <Textarea {...p} value={body} maxLength={5000} onChange={(e) => setBody(e.target.value)} placeholder="What you checked, what you found, what is still open" />}</Field>
          <Button type="submit" size="sm" busy={add.isPending} disabled={!body.trim()}>Add note</Button>
        </form>
      )}
    </div>
  );
}

export function History({ items }: { items: Audit[] }) {
  if (!items.length) return <p className="text-ink-2">No changes recorded.</p>;
  return (
    <ol className="space-y-2.5">
      {items.map((h) => (
        <li key={h.id}>
          <p><span className="font-medium">{h.actor}</span> {words(h.action.split(".").pop()).toLowerCase()}</p>
          <p className="text-[13px] text-ink-2 tnum">{utc(h.created_at)}</p>
          {Object.keys(h.details).length > 0 && <p className="text-[13px] text-ink-2 [overflow-wrap:anywhere]">{Object.entries(h.details).map(([k, v]) => `${words(k)}: ${show(v)}`).join("; ")}</p>}
        </li>
      ))}
    </ol>
  );
}
