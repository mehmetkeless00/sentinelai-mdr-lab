"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Download } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { AnalysisPanel } from "@/components/analysis";
import { SeverityBadge, StatusTag, Tag } from "@/components/badges";
import { EventDialog, History, Notes, Simulated, Techniques } from "@/components/domain";
import { useCan, useUser } from "@/components/session";
import { Timeline } from "@/components/timeline";
import { Async, Button, Dialog, DownloadButton, Empty, Facts, Field, Input, PageHeader, Panel, Select, Tabs, Textarea } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { utc, words } from "@/lib/format";
import type { IncidentDetail } from "@/lib/types";

const FLOW = ["open", "investigating", "containment_proposed", "contained", "eradication_proposed", "recovery", "closed"];
const CLASSES = ["credential_compromise", "malware", "phishing", "data_exfiltration", "web_attack", "insider_activity", "authorized_activity", "false_positive", "other"];
const ACTIONS = ["host_isolation_review", "account_disable_review", "credential_reset", "log_review", "network_indicator_review", "escalate"];
const NEXT: Record<string, string> = {
  investigating: "Start investigation", containment_proposed: "Propose containment", contained: "Mark contained",
  eradication_proposed: "Propose eradication", recovery: "Start recovery", closed: "Close incident",
};

function Progress({ status }: { status: string }) {
  const at = FLOW.indexOf(status);
  return (
    <ol className="mb-4 flex gap-1 overflow-x-auto rounded-lg border border-line bg-panel p-3" aria-label="Incident progress">
      {FLOW.map((s, i) => (
        <li key={s} aria-current={i === at ? "step" : undefined} className={cn("flex min-w-28 flex-1 items-center gap-1.5 border-t-2 pt-2 text-[13px]", i <= at ? "border-accent text-ink" : "border-line-strong text-ink-3", i === at && "font-semibold")}>
          {i < at && <Check className="size-3.5 text-accent-ink" aria-label="done" />}{words(s)}
        </li>
      ))}
    </ol>
  );
}

function CloseDialog({ open, setOpen, busy, save }: { open: boolean; setOpen: (o: boolean) => void; busy: boolean; save: (b: object) => void }) {
  const [tried, setTried] = useState(false);
  const [kind, setKind] = useState("");
  const [text, setText] = useState("");
  function submit(e: FormEvent) {
    e.preventDefault(); setTried(true);
    if (kind && text.trim()) save({ status: "closed", classification: kind, resolution_summary: text.trim() });
  }
  return (
    <Dialog open={open} onOpenChange={setOpen} title="Close incident" description="Open alerts in this incident get the matching verdict. Without containment, only a false positive or authorised activity can be closed.">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Classification" error={tried && !kind ? "Choose a classification." : undefined}>{(p) => <Select {...p} value={kind} onChange={(e) => setKind(e.target.value)}><option value="">Choose</option>{CLASSES.map((c) => <option key={c} value={c}>{words(c)}</option>)}</Select>}</Field>
        <Field label="Resolution summary" error={tried && !text.trim() ? "Write what happened and how it ended." : undefined}>{(p) => <Textarea {...p} className="min-h-28" maxLength={5000} value={text} onChange={(e) => setText(e.target.value)} />}</Field>
        <Button type="submit" variant="primary" busy={busy}>Close incident</Button>
      </form>
    </Dialog>
  );
}

function Response({ incident }: { incident: IncidentDetail }) {
  const can = useCan("analyst") && incident.status !== "closed";
  const client = useQueryClient();
  const done = () => void client.invalidateQueries({ queryKey: ["incident", incident.id] });
  const propose = useMutation({ mutationFn: (body: object) => api(`/incidents/${incident.id}/actions`, { method: "POST", body }), onSuccess: () => { toast.success("Action proposed"); done(); } });
  const decide = useMutation({ mutationFn: ({ id, state }: { id: number; state: string }) => api(`/incidents/${incident.id}/actions/${id}`, { method: "PATCH", body: { state } }), onSuccess: done });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    propose.mutate(Object.fromEntries(new FormData(form)), { onSuccess: () => form.reset() });
  }
  const targets = [...incident.affected_assets.map((a) => a.hostname), ...incident.affected_identities];
  return (
    <div className="space-y-5">
      <p className="rounded-md border border-line-strong bg-page px-3 py-2"><strong className="font-semibold">Simulated response only.</strong> <span className="text-ink-2">These steps are written to this lab. Nothing is sent to a device, account or network.</span></p>
      {incident.actions.length === 0 && <p className="text-ink-2">No response action yet.</p>}
      <ul className="divide-y divide-line/60">
        {incident.actions.map((a) => (
          <li key={a.id} className="flex flex-wrap items-start justify-between gap-3 py-3 first:pt-0">
            <div className="min-w-0"><p className="font-medium">{words(a.action_type)}: {a.target}</p><p className="text-ink-2">{a.rationale}</p><p className="text-[13px] text-ink-3">{a.decided_by ? `${words(a.state)} by ${a.decided_by}, ${utc(a.decided_at)}` : `Proposed ${utc(a.created_at)}`}</p></div>
            <div className="flex items-center gap-2"><Tag value={a.state} label={a.state === "simulated" ? "Simulated, not executed" : undefined} />
              {can && a.state === "proposed" && <><Button size="sm" onClick={() => decide.mutate({ id: a.id, state: "approved" })}>Approve</Button><Button size="sm" variant="ghost" onClick={() => decide.mutate({ id: a.id, state: "rejected" })}>Reject</Button></>}
              {can && a.state === "approved" && <Button size="sm" onClick={() => decide.mutate({ id: a.id, state: "simulated" })}>Simulate</Button>}</div>
          </li>
        ))}
      </ul>
      {can && (
        <form onSubmit={submit} className="grid gap-3 border-t border-line pt-4 md:grid-cols-2">
          <Field label="Action">{(p) => <Select {...p} name="action_type">{ACTIONS.map((a) => <option key={a} value={a}>{words(a)}</option>)}</Select>}</Field>
          <Field label="Target">{(p) => <><Input {...p} name="target" required maxLength={255} list="targets" placeholder="Host, user or address" /><datalist id="targets">{targets.map((t) => <option key={t} value={t} />)}</datalist></>}</Field>
          <div className="md:col-span-2"><Field label="Reason">{(p) => <Textarea {...p} name="rationale" required maxLength={5000} className="min-h-16" />}</Field></div>
          <div><Button type="submit" size="sm" busy={propose.isPending}>Propose action</Button></div>
        </form>
      )}
    </div>
  );
}

function Evidence({ incident }: { incident: IncidentDetail }) {
  const can = useCan("analyst") && incident.status !== "closed";
  const client = useQueryClient();
  const [event, setEvent] = useState<number | null>(null);
  const add = useMutation({ mutationFn: (body: object) => api(`/incidents/${incident.id}/evidence`, { method: "POST", body }), onSuccess: () => { toast.success("Evidence added"); void client.invalidateQueries({ queryKey: ["incident", incident.id] }); } });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    const id = String(data.get("event_id"));
    add.mutate({ title: data.get("title"), description: data.get("description"), event_id: id ? Number(id) : null }, { onSuccess: () => form.reset() });
  }
  return (
    <div className="space-y-4">
      {incident.evidence.length === 0 && <p className="text-ink-2">No evidence saved. Events of linked alerts are already in the timeline; save here what you want to point out.</p>}
      <ul className="space-y-3">{incident.evidence.map((e) => <li key={e.id}><p className="font-medium">{e.title}{e.event_id && <button type="button" onClick={() => setEvent(e.event_id)} className="ml-2 font-normal text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">event {e.event_id}</button>}</p><p className="whitespace-pre-wrap">{e.description}</p><p className="text-[13px] text-ink-2">{e.added_by}, {utc(e.created_at)}</p></li>)}</ul>
      {can && (
        <form onSubmit={submit} className="grid gap-3 border-t border-line pt-4 md:grid-cols-[1fr_10rem]">
          <Field label="Title">{(p) => <Input {...p} name="title" required maxLength={255} />}</Field>
          <Field label="Event number, optional">{(p) => <Input {...p} name="event_id" type="number" min={1} />}</Field>
          <div className="md:col-span-2"><Field label="What it shows">{(p) => <Textarea {...p} name="description" maxLength={5000} className="min-h-16" />}</Field></div>
          <div><Button type="submit" size="sm" busy={add.isPending}>Add evidence</Button></div>
        </form>
      )}
      <EventDialog id={event} onClose={() => setEvent(null)} />
    </div>
  );
}

function Alerts({ incident }: { incident: IncidentDetail }) {
  const can = useCan("analyst") && incident.status !== "closed";
  const client = useQueryClient();
  const refresh = () => void client.invalidateQueries();
  const unlink = useMutation({ mutationFn: (id: number) => api(`/incidents/${incident.id}/alerts/${id}`, { method: "DELETE" }), onSuccess: () => { toast.success("Alert removed from the incident"); refresh(); } });
  const link = useMutation({ mutationFn: (id: number) => api(`/incidents/${incident.id}/alerts`, { method: "POST", body: { alert_id: id } }), onSuccess: () => { toast.success("Alert linked"); refresh(); } });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    link.mutate(Number(new FormData(form).get("alert")), { onSuccess: () => form.reset() });
  }
  return (
    <div className="space-y-4">
      <p className="text-ink-2">{incident.caveat}</p>
      <ul className="divide-y divide-line/60">
        {incident.alerts.map((a) => (
          <li key={a.id} className="py-3 first:pt-0">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0"><Link href={`/alerts/${a.id}`} className="font-medium [overflow-wrap:anywhere] hover:text-accent-ink hover:underline">{a.title}</Link><p className="text-[13px] text-ink-2">{utc(a.last_event_at)}, {a.rule_id}, {a.tactics.map((t) => words(t)).join(", ")}</p></div>
              <div className="flex items-center gap-3"><SeverityBadge value={a.severity} /><StatusTag status={a.status} disposition={a.disposition} />{can && incident.alerts.length > 1 && <Button size="sm" variant="ghost" onClick={() => unlink.mutate(a.id)}>Remove</Button>}</div>
            </div>
            {a.link_reasons.breakdown ? (
              <details className="mt-1.5"><summary className="cursor-pointer text-[13px] text-ink-2">Linked with {a.link_score} points (needs {a.link_reasons.threshold}) to alert {a.link_reasons.matched_alert_id}</summary>
                <ul className="mt-1.5 max-w-lg space-y-1 text-ink-2">{a.link_reasons.breakdown.map((b, i) => <li key={i} className="flex justify-between gap-4"><span>{b.detail}</span><span className="tnum">{b.points > 0 ? "+" : ""}{b.points}</span></li>)}</ul></details>
            ) : <p className="mt-1 text-[13px] text-ink-2">{a.linked_by === "correlation-engine" || a.linked_by === "system" ? "First alert of this incident" : `Linked by ${a.linked_by}`}</p>}
          </li>
        ))}
      </ul>
      {can && <form onSubmit={submit} className="flex items-end gap-2 border-t border-line pt-4"><div className="w-40"><Field label="Link another alert">{(p) => <Input {...p} name="alert" type="number" min={1} required placeholder="Alert number" />}</Field></div><Button type="submit" size="md" busy={link.isPending}>Link</Button></form>}
    </div>
  );
}

function Detail({ incident }: { incident: IncidentDetail }) {
  const can = useCan("analyst");
  const user = useUser();
  const client = useQueryClient();
  const [closing, setClosing] = useState(false);
  const [event, setEvent] = useState<number | null>(null);
  const update = useMutation({
    mutationFn: (body: object) => api(`/incidents/${incident.id}`, { method: "PATCH", body }),
    onSuccess: () => { setClosing(false); toast.success("Incident updated"); void client.invalidateQueries(); },
  });
  return (
    <>
      <PageHeader back={{ href: "/incidents", label: "Incidents" }} title={incident.title}
        description={<span className="flex flex-wrap items-center gap-x-4 gap-y-1.5"><span className="tnum">INC-{incident.id}</span><SeverityBadge value={incident.severity} /><Tag value={incident.status} />{incident.is_simulated && <Simulated />}</span>}
        action={<>
          <DownloadButton href={`/api/v1/incidents/${incident.id}/report.md`}><Download aria-hidden /> Report</DownloadButton>
          {can && incident.allowed_transitions.map((s, i) => <Button key={s} variant={i === 0 ? "primary" : "outline"} busy={update.isPending} onClick={() => s === "closed" ? setClosing(true) : update.mutate({ status: s, ...(incident.assigned_to ? {} : { assigned_to: user.username }) })}>{incident.status === "closed" ? "Reopen" : incident.status === "containment_proposed" && s === "investigating" ? "Back to investigation" : NEXT[s] ?? words(s)}</Button>)}
        </>} />
      <CloseDialog open={closing} setOpen={setClosing} busy={update.isPending} save={(b) => update.mutate(b)} />
      <Progress status={incident.status} />
      {incident.resolution_summary && <Panel className="mb-4" title={`Outcome: ${words(incident.classification)}`}><p className="whitespace-pre-wrap">{incident.resolution_summary}</p></Panel>}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <Panel>
          <Tabs label="Incident details" tabs={[
            { id: "alerts", label: `Alerts (${incident.alerts.length})`, content: <Alerts incident={incident} /> },
            { id: "timeline", label: "Timeline", content: incident.timeline.length ? <Timeline items={incident.timeline} onEvent={setEvent} /> : <Empty title="Nothing on the timeline yet" /> },
            { id: "response", label: `Response (${incident.actions.length})`, content: <Response incident={incident} /> },
            { id: "evidence", label: `Evidence (${incident.evidence.length})`, content: <Evidence incident={incident} /> },
            { id: "analysis", label: "Analysis", content: <AnalysisPanel subject="incident" id={incident.id} /> },
            { id: "notes", label: `Notes (${incident.notes.length})`, content: <Notes notes={incident.notes} path={`/incidents/${incident.id}/notes`} queryKey={["incident", incident.id]} /> },
            { id: "history", label: "History", content: <History items={incident.history} /> },
          ]} />
        </Panel>
        <div className="space-y-4">
          <Panel title="Details"><Facts items={[["Assigned to", incident.assigned_to ?? "Unassigned"], ["Created by", words(incident.created_by)], ["First event", utc(incident.first_event_at)], ["Last event", utc(incident.last_event_at)], ["Created", utc(incident.created_at)], ["Contained", utc(incident.contained_at)], ["Closed", utc(incident.closed_at)]]} /></Panel>
          <Panel title="Affected hosts">{incident.affected_assets.length ? <ul className="space-y-1.5">{incident.affected_assets.map((a) => <li key={a.hostname}><Link className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink" href={`/timeline?kind=hostname&value=${encodeURIComponent(a.hostname)}`}>{a.hostname}</Link><span className="text-ink-2">{a.criticality ? `, ${a.criticality} criticality` : ", not in the inventory"}</span></li>)}</ul> : <p className="text-ink-2">None identified.</p>}</Panel>
          <Panel title="Affected identities">{incident.affected_identities.length ? <ul className="space-y-1.5">{incident.affected_identities.map((u) => <li key={u}><Link className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink" href={`/timeline?kind=username&value=${encodeURIComponent(u)}`}>{u}</Link></li>)}</ul> : <p className="text-ink-2">None identified.</p>}</Panel>
          <Panel title="ATT&CK techniques"><Techniques items={incident.techniques} /></Panel>
        </div>
      </div>
      <EventDialog id={event} onClose={() => setEvent(null)} />
    </>
  );
}

export default function IncidentPage() {
  const id = Number(useParams<{ id: string }>().id);
  const incident = useQuery({ queryKey: ["incident", id], queryFn: () => Number.isInteger(id) ? api<IncidentDetail>(`/incidents/${id}`) : Promise.reject(new ApiError(404, "not_found", "This incident does not exist.")) });
  return <Async query={incident} rows={10}>{(i) => <Detail key={i.id} incident={i} />}</Async>;
}
