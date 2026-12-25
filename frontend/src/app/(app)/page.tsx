"use client";

import { useQuery } from "@tanstack/react-query";
import { ShieldAlert } from "lucide-react";
import Link from "next/link";
import { BarList, SeverityBars, TimeChart } from "@/components/charts";
import { FilterRow, RangeFilter } from "@/components/filters";
import { AlertList } from "@/components/domain";
import { Async, LinkButton, PageHeader, Panel } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, duration, words } from "@/lib/format";
import { rangeParams, useUrlState } from "@/lib/hooks";
import type { Alert, Overview, Page } from "@/lib/types";

const TIMING: [keyof Overview["timing"], string][] = [
  ["detection_latency_seconds", "Detection latency"], ["time_to_acknowledge_seconds", "Time to acknowledge"],
  ["mttd_seconds", "MTTD, live data"], ["mttd_simulated_seconds", "MTTD, simulated data"], ["mttr_seconds", "MTTR, to containment"],
];
const DEFINITION: Record<string, string> = {
  detection_latency_seconds: "detection_latency", time_to_acknowledge_seconds: "time_to_acknowledge",
  mttd_seconds: "mttd", mttd_simulated_seconds: "mttd", mttr_seconds: "mttr",
};

export default function OverviewPage() {
  const url = useUrlState();
  const range = url.get("range") || "7d";
  const overview = useQuery({
    queryKey: ["overview", url.text],
    queryFn: () => api<Overview>(`/metrics/overview${query(rangeParams(range, url.get("start"), url.get("end")))}`),
    refetchInterval: 30_000,
  });
  const next = useQuery({
    queryKey: ["alerts", "next"],
    queryFn: () => api<Page<Alert>>("/alerts?status=new&status=in_progress&sort=severity&order=desc&page_size=5"),
    refetchInterval: 15_000,
  });
  return (
    <>
      <PageHeader title="Security overview" description="What needs attention now, and how the pipeline performed in the selected period."
        action={<LinkButton href="/simulation" variant="primary">Run a scenario</LinkButton>} />
      <FilterRow><RangeFilter url={url} initial="7d" /></FilterRow>
      <Async query={overview} rows={8}>
        {(o) => (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-3 xl:grid-cols-6">
              {([
                ["Active alerts", o.totals.active_alerts, "/alerts?status=active"], ["Critical alerts", o.totals.critical_alerts, "/alerts?severity=critical"],
                ["Open incidents", o.totals.open_incidents, "/incidents?status=active"], ["Closed incidents", o.totals.closed_incidents, "/incidents?status=closed"],
                ["All alerts", o.totals.alerts, "/alerts"], ["Events", o.totals.events, "/events"],
              ] as const).map(([label, value, href]) => (
                <Link key={label} href={href} className="bg-panel px-4 py-3 hover:bg-raised">
                  <span className="block text-[13px] text-ink-2">{label}</span>
                  <span className="block text-2xl font-semibold">{count(value)}</span>
                </Link>
              ))}
            </div>
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
              <Panel title="Next to review" note="Open alerts, highest severity first" action={<LinkButton href="/alerts" size="sm" variant="ghost">All alerts</LinkButton>}>
                <Async query={next} rows={4}>{(p) => <AlertList alerts={p.items} empty="No open alerts. Run a scenario to create some." />}</Async>
              </Panel>
              <Panel title="Alerts by severity"><SeverityBars values={o.alerts_by_severity} /></Panel>
            </div>
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <Panel title="Events"><TimeChart points={o.events_over_time} label="Events" bucket={o.period.bucket} /></Panel>
              <Panel title="Alerts"><TimeChart points={o.alerts_over_time} label="Alerts" bucket={o.period.bucket} /></Panel>
            </div>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              <Panel title="Rules that fire most"><BarList empty="No alerts in this period." items={o.top_rules.map((r) => ({ key: r.rule_id, value: r.count, title: r.name, label: <Link href={`/rules/${r.rule_id}`} className="hover:underline">{r.name}</Link> }))} /></Panel>
              <Panel title="Hosts with alerts"><BarList empty="No host in these alerts." items={o.top_assets.map((a) => ({ key: a.hostname, value: a.count, label: <Link href={`/timeline?kind=hostname&value=${encodeURIComponent(a.hostname)}`} className="hover:underline">{a.hostname}{a.criticality && <span className="text-ink-2">, criticality {a.criticality}</span>}</Link> }))} /></Panel>
              <Panel title="Users with alerts"><BarList empty="No user in these alerts." items={o.top_users.map((u) => ({ key: u.username, value: u.count, label: <Link href={`/timeline?kind=username&value=${encodeURIComponent(u.username)}`} className="hover:underline">{u.username}</Link> }))} /></Panel>
            </div>
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
              <Panel title="Response times">
                <dl className="divide-y divide-line/60">
                  {TIMING.map(([key, label]) => (
                    <div key={key} className="grid gap-x-4 py-2 first:pt-0 last:pb-0 sm:grid-cols-[11rem_6rem_1fr]">
                      <dt>{label}</dt><dd className="font-semibold tnum">{duration(o.timing[key])}</dd>
                      <dd className="text-[13px] text-ink-2">{o.definitions[DEFINITION[key] ?? key]}</dd>
                    </div>
                  ))}
                </dl>
              </Panel>
              <Panel title="Verdicts and coverage">
                <dl className="grid grid-cols-[1fr_auto] gap-y-2">
                  {(["true_positive", "benign_true_positive", "false_positive"] as const).map((v) => <div key={v} className="contents"><dt className="text-ink-2">{words(v)}</dt><dd className="tnum">{count(o.verdicts[v] ?? 0)}</dd></div>)}
                  <dt className="text-ink-2">False positive rate</dt><dd className="tnum">{o.false_positive_rate === null ? "No verdicts yet" : `${(o.false_positive_rate * 100).toFixed(1)}%`}</dd>
                  <dt className="text-ink-2">Techniques with a rule</dt><dd className="tnum"><Link className="hover:underline" href="/mitre">{o.attack_coverage.techniques}</Link></dd>
                </dl>
                <p className="mt-3 flex gap-2 text-[13px] text-ink-2"><ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden /> A mapped technique means one behaviour is covered, not the whole technique.</p>
              </Panel>
            </div>
          </div>
        )}
      </Async>
    </>
  );
}
