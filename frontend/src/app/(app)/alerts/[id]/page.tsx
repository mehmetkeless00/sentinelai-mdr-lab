"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { AnalysisPanel } from "@/components/analysis";
import { Confidence, SeverityBadge, StatusTag, Tag } from "@/components/badges";
import { AlertList, EventTable, History, Indicators, Notes, Simulated, Techniques, show } from "@/components/domain";
import { useCan, useUser } from "@/components/session";
import { Async, Button, Dialog, Facts, Field, PageHeader, Panel, Select, Tabs, Table, Td, Textarea, Th } from "@/components/ui";
import { ApiError, api } from "@/lib/api";
import { duration, operator, utc, words } from "@/lib/format";
import type { AlertDetail, Disposition } from "@/lib/types";

const VERDICTS: Record<Disposition, string> = {
  true_positive: "The activity is malicious or against policy.",
  benign_true_positive: "The rule was right about the behaviour, but the behaviour is allowed.",
  false_positive: "The rule fired on something it should not match.",
};

function WhyItFired({ alert }: { alert: AlertDetail }) {
  const x = alert.explanation;
  const { value, threshold, label } = x.measured;
  return (
    <div className="space-y-4">
      <p>{alert.rule.description}</p>
      <div className="rounded-md bg-page px-4 py-3">
        <p className="text-ink-2">{words(label)}</p>
        <p className="mt-0.5"><span className="text-2xl font-semibold tnum">{value.toLocaleString("en-US")}</span><span className="text-ink-2"> measured, the rule needs {threshold.toLocaleString("en-US")}{x.window_seconds ? ` within ${duration(x.window_seconds)}` : ""}</span></p>
        {Object.keys(x.group).length > 0 && <p className="mt-1 text-[13px] text-ink-2">Grouped by {Object.entries(x.group).map(([k, v]) => `${words(k).toLowerCase()} ${show(v)}`).join(", ")}</p>}
      </div>
      {x.baseline && <p>New value <code>{x.baseline.new_value}</code> for {words(x.baseline.field).toLowerCase()}. In the previous {x.baseline.lookback_days} days ({x.baseline.history_events} events) only these were seen: {x.baseline.known_values.join(", ") || "none"}.</p>}
      <Table label="Matched conditions">
        <thead><tr><Th className="pl-0">Condition</Th><Th>Expected</Th><Th className="pr-0">Observed</Th></tr></thead>
        <tbody>{x.conditions.map((c, i) => (
          <tr key={i}><Td className="pl-0"><code>{c.field}</code> <span className="text-ink-2">{operator(c.op)}</span>{c.step && <span className="block text-[13px] text-ink-2">Step: {words(c.step)}</span>}</Td>
            <Td className="mono [overflow-wrap:anywhere]">{show(c.expected)}</Td><Td className="mono pr-0 [overflow-wrap:anywhere]">{show(c.observed)}</Td></tr>
        ))}</tbody>
      </Table>
      <p>Confidence {alert.confidence}: the rule starts at {x.base_confidence}{x.confidence_modifiers.map((m) => `, ${m.change > 0 ? "+" : ""}${m.change} because ${m.reason.charAt(0).toLowerCase()}${m.reason.slice(1)}`).join("")}.</p>
    </div>
  );
}

function VerdictDialog({ alert, open, setOpen, save, busy }: {
  alert: AlertDetail; open: boolean; setOpen: (o: boolean) => void; busy: boolean;
  save: (body: { status: "resolved"; disposition: Disposition; resolution_reason: string }) => void;
}) {
  const [verdict, setVerdict] = useState<Disposition | "">("");
  const [reason, setReason] = useState("");
  const [tried, setTried] = useState(false);
  function submit(e: FormEvent) {
    e.preventDefault();
    setTried(true);
    if (verdict && reason.trim()) save({ status: "resolved", disposition: verdict, resolution_reason: reason.trim() });
  }
  return (
    <Dialog open={open} onOpenChange={setOpen} title="Close this alert" description="The verdict and its reason stay in the audit trail and in the metrics.">
      <form onSubmit={submit} className="space-y-4">
        <fieldset className="space-y-2">
          <legend className="mb-1 text-[13px] font-medium text-ink-2">Verdict</legend>
          {(Object.entries(VERDICTS) as [Disposition, string][]).map(([v, text]) => (
            <label key={v} className="flex cursor-pointer gap-3 rounded-md border border-line-strong p-3 has-checked:border-accent has-checked:bg-accent/10">
              <input type="radio" name="verdict" value={v} checked={verdict === v} onChange={() => setVerdict(v)} className="mt-1 accent-accent" />
              <span><span className="block font-medium">{words(v)}</span><span className="text-ink-2">{text}</span></span>
            </label>
          ))}
          {tried && !verdict && <p role="alert" className="text-[13px] text-high">Choose a verdict.</p>}
        </fieldset>
        <Field label="Reason" error={tried && !reason.trim() ? "Write the evidence behind the verdict." : undefined}>
          {(p) => <Textarea {...p} value={reason} maxLength={5000} onChange={(e) => setReason(e.target.value)} placeholder={`What shows that ${alert.username ?? alert.hostname ?? "this activity"} is or is not a threat?`} />}
        </Field>
        <Button type="submit" variant="primary" busy={busy}>Close alert</Button>
      </form>
    </Dialog>
  );
}

function Checklist({ alert }: { alert: AlertDetail }) {
  const steps = alert.rule.investigation_guidance;
  const key = `triage:${alert.id}`;
  const [done, setDone] = useState<number[]>(() => {
    try { return JSON.parse(sessionStorage.getItem(key) ?? "[]"); } catch { return []; }
  });
  function toggle(i: number) {
    const next = done.includes(i) ? done.filter((x) => x !== i) : [...done, i];
    setDone(next);
    sessionStorage.setItem(key, JSON.stringify(next));
  }
  return (
    <>
      <ul className="space-y-2.5">
        {steps.map((s, i) => (
          <li key={s}><label className="flex cursor-pointer gap-2.5"><input type="checkbox" checked={done.includes(i)} onChange={() => toggle(i)} className="mt-1 size-4 shrink-0 accent-accent" /><span className={done.includes(i) ? "text-ink-2" : ""}>{s}</span></label></li>
        ))}
      </ul>
      <p className="mt-3 text-[13px] text-ink-3">{done.length} of {steps.length} checked. Only a memory aid for this browser tab; write findings as a note.</p>
    </>
  );
}

function Detail({ alert }: { alert: AlertDetail }) {
  const can = useCan("analyst");
  const user = useUser();
  const router = useRouter();
  const client = useQueryClient();
  const [closing, setClosing] = useState(false);
  const refresh = () => client.invalidateQueries();
  const update = useMutation({
    mutationFn: (body: object) => api(`/alerts/${alert.id}`, { method: "PATCH", body }),
    onSuccess: () => { setClosing(false); toast.success("Alert updated"); void refresh(); },
  });
  const escalate = useMutation({
    mutationFn: () => api<{ incident_id: number }>(`/alerts/${alert.id}/escalate`, { method: "POST" }),
    onSuccess: (r) => { toast.success("Alert escalated"); void refresh(); router.push(`/incidents/${r.incident_id}`); },
  });
  const link = alert.incident;
  return (
    <>
      <PageHeader back={{ href: "/alerts", label: "Alerts" }} title={alert.title}
        description={<span className="flex flex-wrap items-center gap-x-4 gap-y-1.5"><SeverityBadge value={alert.severity} /><StatusTag status={alert.status} disposition={alert.disposition} /><Link href={`/rules/${alert.rule_id}`} className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">{alert.rule_id}, version {alert.rule_version}</Link>{alert.is_simulated && <Simulated />}</span>}
        action={can && (alert.status === "resolved"
          ? <Button busy={update.isPending} onClick={() => update.mutate({ status: "in_progress" })}>Reopen</Button>
          : <>
              {alert.status === "new" && <Button busy={update.isPending} onClick={() => update.mutate({ status: "in_progress", assigned_to: user.username })}>Start triage</Button>}
              {!link && <Button busy={escalate.isPending} onClick={() => escalate.mutate()}>Escalate to incident</Button>}
              <Button variant="primary" onClick={() => setClosing(true)}>Close with verdict</Button>
            </>)} />
      <VerdictDialog alert={alert} open={closing} setOpen={setClosing} busy={update.isPending} save={(b) => update.mutate(b)} />
      {alert.resolution_reason && <Panel className="mb-4" title={`Verdict: ${words(alert.disposition)}`}><p className="whitespace-pre-wrap">{alert.resolution_reason}</p><p className="mt-1 text-[13px] text-ink-2">Closed {utc(alert.resolved_at)}</p></Panel>}
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-4">
          <Panel title="Why it fired" note="Written by the detection engine, without AI"><WhyItFired alert={alert} /></Panel>
          <Panel>
            <Tabs label="Alert details" tabs={[
              { id: "evidence", label: `Evidence (${alert.events.length})`, content: <>{alert.event_count > alert.events.length && <p className="mb-2 text-ink-2">Showing {alert.events.length} of {alert.event_count} evidence events.</p>}<EventTable events={alert.events} /></> },
              { id: "context", label: "Context, 30 min around", content: <><p className="mb-2 text-ink-2">Other events from the same user or host. They did not trigger the rule.</p><EventTable events={alert.context_events} empty="No other events around this alert" /></> },
              { id: "analysis", label: "Analysis", content: <AnalysisPanel subject="alert" id={alert.id} /> },
              { id: "related", label: `Related alerts (${alert.related_alerts.length})`, content: <AlertList alerts={alert.related_alerts} empty="No other alert shares an entity with this one." /> },
              { id: "notes", label: `Notes (${alert.notes.length})`, content: <Notes notes={alert.notes} path={`/alerts/${alert.id}/notes`} queryKey={["alert", alert.id]} /> },
              { id: "history", label: "History", content: <History items={alert.history} /> },
            ]} />
          </Panel>
        </div>
        <div className="space-y-4">
          <Panel title={`Priority ${alert.priority.level}`}><ul className="list-disc space-y-1 pl-4 text-ink-2">{alert.priority.reasons.map((r) => <li key={r}>{r}</li>)}</ul></Panel>
          <Panel title="Triage checklist"><Checklist key={alert.id} alert={alert} /></Panel>
          <Panel title="Details">
            <Facts items={[
              ["Confidence", <Confidence key="c" value={alert.confidence} />],
              ["User", alert.username && <Link className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink" href={`/timeline?kind=username&value=${encodeURIComponent(alert.username)}`}>{alert.username}</Link>],
              ["Host", alert.hostname && <Link className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink" href={`/timeline?kind=hostname&value=${encodeURIComponent(alert.hostname)}`}>{alert.hostname}</Link>],
              ["Asset", alert.asset ? `${words(alert.asset.asset_type)}, criticality ${alert.asset.criticality}` : "Not in the inventory"],
              ["Source IP", alert.source_ip && <code>{alert.source_ip}</code>], ["Destination IP", alert.destination_ip && <code>{alert.destination_ip}</code>],
              ["First event", utc(alert.first_event_at)], ["Last event", utc(alert.last_event_at)], ["Alert created", utc(alert.created_at)],
              ["Times updated", alert.occurrences - 1],
            ]} />
            {can && alert.status !== "resolved" && (
              <div className="mt-3"><Field label="Assigned to">{(p) => (
                <Select {...p} value={alert.assigned_to ?? ""} disabled={update.isPending} onChange={(e) => update.mutate({ assigned_to: e.target.value || null })}>
                  <option value="">Unassigned</option><option value={user.username}>{user.username} (me)</option>
                  {alert.assigned_to && alert.assigned_to !== user.username && <option value={alert.assigned_to}>{alert.assigned_to}</option>}
                </Select>)}</Field></div>
            )}
          </Panel>
          {link && (
            <Panel title="Incident">
              <Link href={`/incidents/${link.id}`} className="font-medium hover:text-accent-ink hover:underline">{link.title}</Link>
              <div className="mt-1.5 flex gap-3"><SeverityBadge value={link.severity} /><Tag value={link.status} /></div>
              {link.reasons.breakdown && <ul className="mt-3 space-y-1 text-ink-2">{link.reasons.breakdown.map((b, i) => <li key={i} className="flex justify-between gap-3"><span>{b.detail}</span><span className="tnum">{b.points > 0 ? "+" : ""}{b.points}</span></li>)}</ul>}
              {link.reasons.caveat && <p className="mt-2 text-[13px] text-ink-3">{link.reasons.caveat}</p>}
            </Panel>
          )}
          <Panel title="Threat intelligence"><Indicators items={alert.indicators} /></Panel>
          <Panel title="ATT&CK techniques"><Techniques items={alert.techniques} /></Panel>
          <Panel title="Known false positives"><ul className="list-disc space-y-1 pl-4 text-ink-2">{alert.rule.false_positives.map((f) => <li key={f}>{f}</li>)}</ul></Panel>
        </div>
      </div>
    </>
  );
}

export default function AlertPage() {
  const id = Number(useParams<{ id: string }>().id);
  const alert = useQuery({ queryKey: ["alert", id], queryFn: () => Number.isInteger(id) ? api<AlertDetail>(`/alerts/${id}`) : Promise.reject(new ApiError(404, "not_found", "This alert does not exist.")) });
  return <Async query={alert} rows={10}>{(a) => <Detail key={a.id} alert={a} />}</Async>;
}
