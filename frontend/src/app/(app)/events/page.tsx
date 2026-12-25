"use client";

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Upload } from "lucide-react";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { SEVERITY_ORDER } from "@/components/badges";
import { EventTable } from "@/components/domain";
import { FilterRow, FilterSelect, RangeFilter, SearchBox } from "@/components/filters";
import { useCan } from "@/components/session";
import { Async, Button, Dialog, Failure, Field, Input, Loading, PageHeader, Panel, Select, Table, Td, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, utc, words } from "@/lib/format";
import { rangeParams, useUrlState } from "@/lib/hooks";
import type { EventPage, IngestResult } from "@/lib/types";

interface Sources { source_types: string[]; formats: string[]; max_upload_bytes: number; max_batch_events: number }
interface Batch { id: number; source_type: string; input_format: string; filename: string | null; submitted_by: string; received: number; accepted: number; duplicates: number; rejected: number; duration_ms: number; created_at: string }

function UploadDialog({ sources }: { sources: Sources }) {
  const [open, setOpen] = useState(false);
  const [problem, setProblem] = useState("");
  const client = useQueryClient();
  const upload = useMutation({
    mutationFn: (form: FormData) => api<IngestResult>("/events/upload", { method: "POST", form }),
    onSuccess: (r) => { toast.success(`${count(r.accepted)} events accepted`); void client.invalidateQueries(); },
  });
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const file = form.get("file");
    if (!(file instanceof File) || !file.size) return setProblem("Choose a file that is not empty.");
    if (file.size > sources.max_upload_bytes) return setProblem(`The file is larger than ${sources.max_upload_bytes / 1_048_576} MB.`);
    setProblem("");
    upload.mutate(form);
  }
  const r = upload.data;
  return (
    <>
      <Button variant="primary" onClick={() => { upload.reset(); setOpen(true); }}><Upload aria-hidden /> Upload logs</Button>
      <Dialog open={open} onOpenChange={setOpen} title="Upload logs" description="Use synthetic data only. The lab is not made for real company or personal logs.">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Log source" hint="Choose mixed when each record has its own source_type.">
            {(p) => <Select {...p} name="source_type" defaultValue="mixed">{sources.source_types.map((s) => <option key={s} value={s}>{words(s)}</option>)}</Select>}
          </Field>
          <Field label="File" error={problem || undefined} hint={`JSON, NDJSON, CSV or plain text. At most ${sources.max_upload_bytes / 1_048_576} MB and ${count(sources.max_batch_events)} events.`}>
            {(p) => <Input {...p} name="file" type="file" accept=".json,.ndjson,.jsonl,.csv,.log,.txt" className="h-auto py-1.5" />}
          </Field>
          <Button type="submit" variant="primary" busy={upload.isPending}>Upload</Button>
        </form>
        {r && (
          <div className="mt-4 border-t border-line pt-4" role="status">
            <p>{count(r.received)} received, {count(r.accepted)} accepted, {count(r.duplicates)} duplicates, {count(r.rejected)} rejected, in {r.duration_ms} ms.</p>
            {r.errors.length > 0 && <ul className="mt-2 max-h-40 space-y-1 overflow-y-auto text-ink-2">{r.errors.map((x) => <li key={x.line}>Line {x.line}: {x.reason}</li>)}</ul>}
          </div>
        )}
      </Dialog>
    </>
  );
}

export default function EventsPage() {
  const url = useUrlState();
  const can = useCan("analyst");
  const sources = useQuery({ queryKey: ["sources"], queryFn: () => api<Sources>("/events/sources"), staleTime: Infinity });
  const batches = useQuery({ queryKey: ["batches"], queryFn: () => api<Batch[]>("/events/batches?limit=10") });
  const order = url.get("order") || "desc";
  const events = useInfiniteQuery({
    queryKey: ["events", url.text],
    initialPageParam: "",
    queryFn: ({ pageParam, signal }) => api<EventPage>(`/events${query({
      q: url.get("q"), source_type: url.get("source"), severity: url.get("severity"), event_outcome: url.get("outcome"),
      username: url.get("username"), hostname: url.get("hostname"), ip: url.get("ip"), simulation_run_id: url.get("run"),
      ...rangeParams(url.get("range"), url.get("start"), url.get("end")), order, cursor: pageParam, limit: 50,
    })}`, { signal }),
    getNextPageParam: (last) => last.next_cursor,
  });
  const first = events.data?.pages[0];
  return (
    <>
      <PageHeader title="Event explorer" description="All sources in one schema. Open an event to compare it with the original record." action={can && sources.data && <UploadDialog sources={sources.data} />} />
      <FilterRow>
        <SearchBox url={url} label="Search events" placeholder="Message, command line, domain or URL" />
        <FilterSelect url={url} name="source" label="Source" options={sources.data?.source_types.filter((s) => s !== "mixed") ?? []} />
        <FilterSelect url={url} name="severity" label="Severity" options={SEVERITY_ORDER} />
        <FilterSelect url={url} name="outcome" label="Outcome" options={["success", "failure", "unknown"]} />
        <RangeFilter url={url} />
        <FilterSelect url={url} name="order" label="Order" all={null} initial="desc" options={[["desc", "Newest first"], ["asc", "Oldest first"]]} />
      </FilterRow>
      <FilterRow>
        <SearchBox url={url} name="username" label="User" placeholder="User, exact" />
        <SearchBox url={url} name="hostname" label="Host" placeholder="Host, exact" />
        <SearchBox url={url} name="ip" label="IP address" placeholder="Source or destination IP" />
        {url.get("run") && <Button onClick={() => url.set({ run: null })}>Simulation run {url.get("run")}, remove filter</Button>}
      </FilterRow>
      <Panel bodyClass="p-0" title={first ? `${count(first.total)}${first.total_capped ? " or more" : ""} events` : "Events"}>
        {events.data ? (
          <>
            <EventTable events={events.data.pages.flatMap((p) => p.items)} empty="No events match these filters" />
            {events.hasNextPage && <div className="p-3 text-center"><Button busy={events.isFetchingNextPage} onClick={() => void events.fetchNextPage()}>Load 50 more</Button></div>}
          </>
        ) : events.error ? <Failure error={events.error} retry={() => void events.refetch()} /> : <div className="p-4"><Loading /></div>}
      </Panel>
      <Panel className="mt-4" bodyClass="p-0" title="Latest ingestion batches">
        <Async query={batches} rows={3}>
          {(list) => (
            <Table label="Ingestion batches">
              <thead><tr><Th>Time (UTC)</Th><Th>Origin</Th><Th>Source</Th><Th className="text-right">Accepted</Th><Th className="text-right">Duplicates</Th><Th className="text-right">Rejected</Th><Th className="text-right">Duration</Th></tr></thead>
              <tbody>{list.map((b) => (
                <tr key={b.id}><Td className="whitespace-nowrap tnum text-ink-2">{utc(b.created_at)}</Td><Td>{b.filename ?? words(b.input_format)}, {b.submitted_by}</Td><Td>{words(b.source_type)}</Td>
                  <Td className="text-right tnum">{count(b.accepted)}</Td><Td className="text-right tnum">{count(b.duplicates)}</Td><Td className="text-right tnum">{count(b.rejected)}</Td><Td className="text-right tnum">{b.duration_ms} ms</Td></tr>
              ))}</tbody>
            </Table>
          )}
        </Async>
      </Panel>
    </>
  );
}
