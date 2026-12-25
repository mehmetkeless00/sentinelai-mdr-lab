"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useParams } from "next/navigation";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { SEVERITY_ORDER, SeverityBadge, Tag } from "@/components/badges";
import { Techniques, show } from "@/components/domain";
import { useCan } from "@/components/session";
import { Async, Button, Facts, Field, Input, LinkButton, PageHeader, Panel, Select, Table, Td, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, duration, operator, utc, words } from "@/lib/format";
import type { BacktestSide, Condition, RuleDetail } from "@/lib/types";

const FIXED = ["match", "sequence", "first_seen"];

function Conditions({ title, items }: { title: string; items: Condition[] }) {
  if (!items.length) return null;
  return <div><p className="mb-1 text-ink-2">{title}</p><ul className="space-y-1">{items.map((c, i) => <li key={i} className="[overflow-wrap:anywhere]"><code>{c.field}</code> <span className="text-ink-2">{operator(c.op)}</span> <code>{show(c.value)}</code></li>)}</ul></div>;
}

function Tuning({ rule }: { rule: RuleDetail }) {
  const admin = useCan("admin");
  const analyst = useCan("analyst");
  const client = useQueryClient();
  const d = rule.definition;
  const countable = !FIXED.includes(d.type);
  const [form, setForm] = useState({ threshold: String(d.threshold), window: String(d.time_window_seconds), severity: rule.severity as string, confidence: String(rule.confidence) });
  const [days, setDays] = useState("7");
  const [note, setNote] = useState("");
  const [tried, setTried] = useState(false);
  const changes: Record<string, unknown> = {};
  if (countable && Number(form.threshold) !== d.threshold) changes.threshold = Number(form.threshold);
  if (d.type !== "match" && d.type !== "first_seen" && Number(form.window) !== d.time_window_seconds) changes.time_window_seconds = Number(form.window);
  if (form.severity !== rule.severity) changes.severity = form.severity;
  if (Number(form.confidence) !== rule.confidence) changes.confidence = Number(form.confidence);
  const changed = Object.keys(changes).length > 0;
  const test = useMutation({
    mutationFn: () => api<{ current: BacktestSide; proposed: BacktestSide }>(`/rules/${rule.rule_id}/backtest${query({ start: new Date(Date.now() - Number(days) * 86_400_000).toISOString() })}`, { method: "POST", body: changes }),
  });
  const save = useMutation({
    mutationFn: (body: object) => api(`/rules/${rule.rule_id}`, { method: "PATCH", body }),
    onSuccess: () => { setNote(""); setTried(false); toast.success("New rule version saved"); void client.invalidateQueries(); },
  });
  function submit(e: FormEvent) { e.preventDefault(); setTried(true); if (changed && note.trim().length >= 3) save.mutate({ ...changes, note: note.trim() }); }
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  if (!analyst) return <p className="text-ink-2">Analysts can test changes. Administrators can save them.</p>;
  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {countable && <Field label="Threshold">{(p) => <Input {...p} type="number" min={1} required value={form.threshold} onChange={set("threshold")} />}</Field>}
        {d.type !== "match" && d.type !== "first_seen" && <Field label="Window, seconds">{(p) => <Input {...p} type="number" min={1} required value={form.window} onChange={set("window")} />}</Field>}
        <Field label="Severity">{(p) => <Select {...p} value={form.severity} onChange={set("severity")}>{SEVERITY_ORDER.map((s) => <option key={s} value={s}>{words(s)}</option>)}</Select>}</Field>
        <Field label="Base confidence">{(p) => <Input {...p} type="number" min={0} max={100} required value={form.confidence} onChange={set("confidence")} />}</Field>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <div className="w-40"><Field label="Test on stored events">{(p) => <Select {...p} value={days} onChange={(e) => setDays(e.target.value)}><option value="1">Last day</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option></Select>}</Field></div>
        <Button busy={test.isPending} onClick={() => test.mutate()}>Run backtest</Button>
      </div>
      {test.data && (
        <div role="status" className="rounded-md bg-page p-3">
          <p><strong className="font-semibold tnum">{test.data.current.hit_count}</strong> hits with the saved rule, <strong className="font-semibold tnum">{test.data.proposed.hit_count}</strong> with these values, over {count(test.data.proposed.events_scanned)} candidate events.</p>
          <p className="text-[13px] text-ink-2">Fewer hits are not better by themselves. Check that the lost hits were not real attacks.</p>
          {test.data.proposed.hits.length > 0 && <Table label="Backtest hits"><thead><tr><Th className="pl-0">Group</Th><Th>Measured</Th><Th>Last event (UTC)</Th></tr></thead><tbody>{test.data.proposed.hits.slice(0, 10).map((h, i) => <tr key={i}><Td className="pl-0">{Object.values(h.group).map(show).join(", ")}</Td><Td className="tnum">{count(h.measured)}</Td><Td className="tnum">{utc(h.last_event_at)}</Td></tr>)}</tbody></Table>}
        </div>
      )}
      {admin && (
        <div className="space-y-3 border-t border-line pt-4">
          <Field label="Reason for the change" error={tried && note.trim().length < 3 ? "Write a short reason." : tried && !changed ? "Nothing was changed." : undefined}>{(p) => <Input {...p} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder="For example: backup server caused 12 false positives" />}</Field>
          <div className="flex gap-2"><Button type="submit" variant="primary" busy={save.isPending}>Save new version</Button>
            <Button busy={save.isPending} onClick={() => { setTried(true); if (note.trim().length >= 3) save.mutate({ enabled: !rule.enabled, note: note.trim() }); }}>{rule.enabled ? "Disable rule" : "Enable rule"}</Button></div>
        </div>
      )}
    </form>
  );
}

function Detail({ rule }: { rule: RuleDetail }) {
  const d = rule.definition;
  return (
    <>
      <PageHeader back={{ href: "/rules", label: "Detection rules" }} title={rule.name} description={<span className="flex flex-wrap items-center gap-x-4 gap-y-1.5"><span>{rule.rule_id}, version {rule.version}</span><SeverityBadge value={rule.severity} /><Tag value={rule.enabled ? "enabled" : "disabled"} /></span>}
        action={<LinkButton href={`/alerts?rule_id=${rule.rule_id}`}>{rule.alert_count} {rule.alert_count === 1 ? "alert" : "alerts"}</LinkButton>} />
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-4">
          <Panel title="Logic">
            <div className="space-y-4">
              <p>{d.description}</p>
              {d.selection && <><Conditions title="All of these" items={d.selection.all} /><Conditions title="At least one of these" items={d.selection.any} /></>}
              {d.steps.map((s, i) => <div key={s.name} className="border-l-2 border-line-strong pl-3"><p className="mb-1 font-medium">Step {i + 1}: {words(s.name)}, at least {s.min_count}</p><Conditions title="All of these" items={s.selection.all} /><Conditions title="At least one of these" items={s.selection.any} /></div>)}
              <Conditions title="Except when" items={d.exclusions} />
            </div>
          </Panel>
          <Panel title="Tuning" note="Test on stored events before saving. Backtests write nothing."><Tuning key={rule.version} rule={rule} /></Panel>
          <Panel title="Similar search in Splunk SPL" note="For comparison. It was not executed in Splunk, and field names depend on your add-ons."><pre className="mono overflow-x-auto rounded-md bg-page p-3">{d.spl.trim()}</pre></Panel>
          <Panel title="Version history" bodyClass="p-0"><Table label="Rule versions"><thead><tr><Th>Version</Th><Th>Changed by</Th><Th>Reason</Th><Th>Time (UTC)</Th></tr></thead><tbody>{rule.versions.map((v) => <tr key={v.version}><Td className="tnum">{v.version}</Td><Td>{v.changed_by}</Td><Td>{v.change_note}</Td><Td className="whitespace-nowrap tnum">{utc(v.created_at)}</Td></tr>)}</tbody></Table></Panel>
        </div>
        <div className="space-y-4">
          <Panel title="Settings"><Facts items={([["Type", words(d.type)], ["Sources", d.event_source.map(words).join(", ")], ["Threshold", FIXED.includes(d.type) ? "Not used by this type" : count(d.threshold)], ["Window", d.type === "match" ? "Per batch" : duration(d.time_window_seconds)], ["Grouped by", d.grouping_fields.map(words).join(", ")], ["Baseline", d.type === "first_seen" ? `${d.lookback_days} days, at least ${d.min_history} events` : null]] as [string, React.ReactNode][]).filter(([, v]) => v !== null)} /></Panel>
          <Panel title="ATT&CK techniques"><Techniques items={rule.techniques} /></Panel>
          <Panel title="How to investigate"><ul className="list-disc space-y-1.5 pl-4">{d.investigation_guidance.map((g) => <li key={g}>{g}</li>)}</ul></Panel>
          <Panel title="Known false positives"><ul className="list-disc space-y-1.5 pl-4">{d.false_positives.map((g) => <li key={g}>{g}</li>)}</ul></Panel>
          <p className="text-[13px] text-ink-2">See also the <Link href="/mitre" className="text-accent-ink underline decoration-accent-ink/40 underline-offset-2 hover:decoration-accent-ink">ATT&amp;CK matrix</Link>.</p>
        </div>
      </div>
    </>
  );
}

export default function RulePage() {
  const { id } = useParams<{ id: string }>();
  const rule = useQuery({ queryKey: ["rule", id], queryFn: () => api<RuleDetail>(`/rules/${encodeURIComponent(id)}`) });
  return <Async query={rule} rows={8}>{(r) => <Detail rule={r} />}</Async>;
}
