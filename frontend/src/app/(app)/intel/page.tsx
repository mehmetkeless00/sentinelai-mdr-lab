"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { Tag } from "@/components/badges";
import { EventTable } from "@/components/domain";
import { FilterRow, FilterSelect, SearchBox } from "@/components/filters";
import { useCan } from "@/components/session";
import { Async, Button, Dialog, Empty, Facts, Field, Input, PageHeader, Pager, Panel, Select, Table, Td, Textarea, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, utc, words } from "@/lib/format";
import { useUrlState } from "@/lib/hooks";
import type { Indicator, Page, SecurityEvent } from "@/lib/types";

const TYPES = ["ip", "domain", "hash", "url"];
const REPUTATIONS = ["malicious", "suspicious", "unknown", "benign"];

function AddDialog() {
  const [open, setOpen] = useState(false);
  const client = useQueryClient();
  const add = useMutation({
    mutationFn: (body: object) => api<Indicator>("/threat-intelligence", { method: "POST", body }),
    onSuccess: (i) => { setOpen(false); toast.success(`Indicator added, ${count(i.match_count)} stored events match`); void client.invalidateQueries({ queryKey: ["intel"] }); },
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    add.mutate({ ...f, confidence: Number(f.confidence), tags: (f.tags ?? "").split(",").map((t) => t.trim().toLowerCase()).filter(Boolean) });
  }
  return (
    <>
      <Button variant="primary" onClick={() => setOpen(true)}><Plus aria-hidden /> Add indicator</Button>
      <Dialog open={open} onOpenChange={setOpen} title="Add indicator" description="The value is compared with stored events only. It is never opened or looked up online.">
        <form onSubmit={submit} className="grid gap-3 sm:grid-cols-2">
          <Field label="Type">{(p) => <Select {...p} name="indicator_type">{TYPES.map((t) => <option key={t} value={t}>{t === "ip" || t === "url" ? t.toUpperCase() : words(t)}</option>)}</Select>}</Field>
          <Field label="Reputation">{(p) => <Select {...p} name="reputation">{REPUTATIONS.map((t) => <option key={t} value={t}>{words(t)}</option>)}</Select>}</Field>
          <div className="sm:col-span-2"><Field label="Value" hint="Defanged values such as hxxp://bad[.]example are accepted.">{(p) => <Input {...p} name="value" required minLength={3} maxLength={2048} className="mono" />}</Field></div>
          <Field label="Confidence, 0 to 100">{(p) => <Input {...p} name="confidence" type="number" min={0} max={100} defaultValue={50} required />}</Field>
          <Field label="Source">{(p) => <Input {...p} name="source" required maxLength={255} placeholder="Who reported it" />}</Field>
          <div className="sm:col-span-2"><Field label="Description">{(p) => <Textarea {...p} name="description" maxLength={2000} className="min-h-16" />}</Field></div>
          <div className="sm:col-span-2"><Field label="Tags" hint="Separate with commas. Use letters, digits and hyphens.">{(p) => <Input {...p} name="tags" />}</Field></div>
          <div><Button type="submit" variant="primary" busy={add.isPending}>Add</Button></div>
        </form>
      </Dialog>
    </>
  );
}

function IndicatorDialog({ id, onClose }: { id: number | null; onClose: () => void }) {
  const can = useCan("analyst");
  const client = useQueryClient();
  const [sure, setSure] = useState(false);
  const item = useQuery({ queryKey: ["intel", "one", id], queryFn: () => api<Indicator & { events: SecurityEvent[] }>(`/threat-intelligence/${id}`), enabled: id !== null });
  const remove = useMutation({ mutationFn: () => api(`/threat-intelligence/${id}`, { method: "DELETE" }), onSuccess: () => { toast.success("Indicator deleted"); onClose(); void client.invalidateQueries({ queryKey: ["intel"], refetchType: "active" }); } });
  return (
    <Dialog open={id !== null} onOpenChange={(o) => { if (!o) onClose(); }} title="Indicator">
      <Async query={item}>
        {(i) => (
          <div className="space-y-4">
            <Facts items={[["Value", <code key="v">{i.value}</code>], ["Type", words(i.indicator_type)], ["Reputation", <Tag key="r" value={i.reputation} />], ["Confidence", i.confidence], ["Source", i.source], ["Description", i.description || "-"], ["Tags", i.tags.join(", ") || "-"], ["First seen", utc(i.first_seen)], ["Last seen", utc(i.last_seen)]]} />
            <div className="-mx-1"><EventTable events={i.events} empty="No stored event contains this indicator" /></div>
            {can && (sure ? <div className="flex flex-wrap items-center gap-2"><span>Delete this indicator and its matches?</span><Button size="sm" variant="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Delete</Button><Button size="sm" variant="ghost" onClick={() => setSure(false)}>Keep</Button></div> : <Button size="sm" onClick={() => setSure(true)}>Delete indicator</Button>)}
          </div>
        )}
      </Async>
    </Dialog>
  );
}

export default function IntelPage() {
  const url = useUrlState();
  const can = useCan("analyst");
  const [open, setOpen] = useState<number | null>(null);
  const page = Math.max(1, Number(url.get("page")) || 1);
  const list = useQuery({ queryKey: ["intel", url.text], queryFn: () => api<Page<Indicator>>(`/threat-intelligence${query({ q: url.get("q"), indicator_type: url.get("type"), reputation: url.get("reputation"), page, page_size: 25 })}`), placeholderData: keepPreviousData });
  return (
    <>
      <PageHeader title="Threat intelligence" description="Local indicators of compromise and where they appear in the logs. The demo set is fictional; no external service is asked." action={can && <AddDialog />} />
      <FilterRow><SearchBox url={url} label="Search indicators" placeholder="Value, description or exact tag" /><FilterSelect url={url} name="type" label="Type" options={TYPES} /><FilterSelect url={url} name="reputation" label="Reputation" options={REPUTATIONS} /></FilterRow>
      <Panel bodyClass="p-0">
        <Async query={list}>
          {(p) => p.items.length === 0 ? <Empty title="No indicators match" /> : (
            <><Table label="Indicators"><thead><tr><Th>Value</Th><Th>Type</Th><Th>Reputation</Th><Th>Confidence</Th><Th>Source</Th><Th className="text-right">Matching events</Th><Th>Last seen (UTC)</Th></tr></thead>
              <tbody>{p.items.map((i) => <tr key={i.id} className="hover:bg-raised/50"><Td className="min-w-64"><button type="button" onClick={() => setOpen(i.id)} className="mono text-left [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{i.value}</button><span className="block text-[13px] text-ink-2">{i.description}</span></Td><Td>{words(i.indicator_type)}</Td><Td><Tag value={i.reputation} /></Td><Td className="tnum">{i.confidence}</Td><Td className="text-ink-2">{i.source}</Td><Td className="text-right tnum">{count(i.match_count)}</Td><Td className="whitespace-nowrap tnum text-ink-2">{utc(i.last_seen)}</Td></tr>)}</tbody></Table>
              <Pager page={p.page} pageSize={p.page_size} total={p.total} onPage={(n) => url.set({ page: String(n) })} /></>
          )}
        </Async>
      </Panel>
      <IndicatorDialog key={open} id={open} onClose={() => setOpen(null)} />
    </>
  );
}
