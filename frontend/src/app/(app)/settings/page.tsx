"use client";

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { toast } from "sonner";
import { Tag } from "@/components/badges";
import { show } from "@/components/domain";
import { useCan, useUser } from "@/components/session";
import { Async, Button, Dialog, Facts, Field, Input, PageHeader, Pager, Panel, Select, Table, Tabs, Td, Th } from "@/components/ui";
import { api, query } from "@/lib/api";
import { count, utc, words } from "@/lib/format";
import type { Audit, Page, User } from "@/lib/types";

const ROLES = ["viewer", "analyst", "admin"];

function Configuration() {
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => api<Record<string, unknown>>("/settings") });
  const pipeline = useQuery({ queryKey: ["pipeline"], queryFn: () => api<{ jobs: Record<string, number> }>("/metrics/pipeline") });
  const health = useQuery({ queryKey: ["health"], queryFn: () => api<Record<string, string>>("/health"), refetchInterval: 15_000 });
  return (
    <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
      <section><h3 className="mb-2 font-semibold">Configuration</h3><p className="mb-3 text-ink-2">Read only. Values come from environment variables when the API starts.</p><Async query={settings}>{(s) => <Facts items={Object.entries(s).map(([k, v]) => [words(k), typeof v === "boolean" ? (v ? "On" : "Off") : typeof v === "number" ? count(v) : show(v)])} />}</Async></section>
      <section><h3 className="mb-2 font-semibold">Health</h3><Async query={health} rows={3}>{(h) => <Facts items={Object.entries(h).map(([k, v]) => [words(k), <Tag key={k} value={v === "ok" ? "good" : "failed"} label={words(v)} />])} />}</Async>
        <h3 className="mt-6 mb-2 font-semibold">Detection jobs</h3><Async query={pipeline} rows={2}>{(p) => Object.keys(p.jobs).length ? <Facts items={Object.entries(p.jobs).map(([k, v]) => [words(k), count(v)])} /> : <p className="text-ink-2">No jobs yet.</p>}</Async></section>
    </div>
  );
}

function NewUser() {
  const [open, setOpen] = useState(false);
  const client = useQueryClient();
  const add = useMutation({ mutationFn: (body: object) => api("/users", { method: "POST", body }), onSuccess: () => { setOpen(false); toast.success("User created"); void client.invalidateQueries({ queryKey: ["users"] }); } });
  function submit(e: FormEvent<HTMLFormElement>) { e.preventDefault(); add.mutate(Object.fromEntries(new FormData(e.currentTarget))); }
  return (
    <>
      <Button size="sm" onClick={() => setOpen(true)}>Add user</Button>
      <Dialog open={open} onOpenChange={setOpen} title="Add user">
        <form onSubmit={submit} className="space-y-3">
          <Field label="Username" hint="Small letters, digits, dot, hyphen or underscore.">{(p) => <Input {...p} name="username" required pattern="[a-z0-9][a-z0-9._\-]{1,62}" autoComplete="off" />}</Field>
          <Field label="Display name">{(p) => <Input {...p} name="display_name" required maxLength={255} />}</Field>
          <Field label="Role">{(p) => <Select {...p} name="role">{ROLES.map((r) => <option key={r} value={r}>{words(r)}</option>)}</Select>}</Field>
          <Field label="Password" hint="At least 12 characters.">{(p) => <Input {...p} name="password" type="password" required minLength={12} maxLength={200} autoComplete="new-password" />}</Field>
          <Button type="submit" variant="primary" busy={add.isPending}>Create user</Button>
        </form>
      </Dialog>
    </>
  );
}

function Users() {
  const me = useUser();
  const client = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api<User[]>("/users") });
  const update = useMutation({ mutationFn: ({ id, ...body }: { id: number; role?: string; is_active?: boolean }) => api(`/users/${id}`, { method: "PATCH", body }), onSuccess: () => { toast.success("User updated"); void client.invalidateQueries({ queryKey: ["users"] }); } });
  return (
    <div className="space-y-3"><NewUser />
      <Async query={users} rows={3}>{(list) => (
        <Table label="Users"><thead><tr><Th className="pl-0">User</Th><Th>Role</Th><Th>State</Th><Th><span className="sr-only">Change</span></Th></tr></thead><tbody>{list.map((u) => (
          <tr key={u.id}><Td className="pl-0">{u.display_name}<span className="block text-[13px] text-ink-2">{u.username}{u.id === me.id && ", you"}</span></Td>
            <Td><Select className="w-32" aria-label={`Role of ${u.username}`} value={u.role} disabled={u.id === me.id || update.isPending} onChange={(e) => update.mutate({ id: u.id, role: e.target.value })}>{ROLES.map((r) => <option key={r} value={r}>{words(r)}</option>)}</Select></Td>
            <Td><Tag value={u.is_active ? "active" : "inactive"} /></Td><Td>{u.id !== me.id && <Button size="sm" disabled={update.isPending} onClick={() => update.mutate({ id: u.id, is_active: !u.is_active })}>{u.is_active ? "Deactivate" : "Activate"}</Button>}</Td></tr>
        ))}</tbody></Table>
      )}</Async></div>
  );
}

function AuditTrail() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const audit = useQuery({ queryKey: ["audit", page, action], queryFn: () => api<Page<Audit>>(`/audit${query({ page, page_size: 25, action })}`), placeholderData: keepPreviousData });
  return (
    <div className="space-y-3">
      <div className="w-48"><Field label="Area">{(p) => <Select {...p} value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }}><option value="">All</option>{["auth", "user", "alert", "incident", "rule", "indicator", "simulation"].map((a) => <option key={a} value={a}>{words(a)}</option>)}</Select>}</Field></div>
      <Async query={audit}>{(p) => (
        <><Table label="Audit trail"><thead><tr><Th className="pl-0">Time (UTC)</Th><Th>Actor</Th><Th>Action</Th><Th>Object</Th><Th>Details</Th></tr></thead><tbody>{p.items.map((a) => <tr key={a.id}><Td className="pl-0 whitespace-nowrap tnum text-ink-2">{utc(a.created_at)}</Td><Td>{a.actor}</Td><Td className="mono whitespace-nowrap">{a.action}</Td><Td className="whitespace-nowrap">{words(a.entity_type)} {a.entity_id}</Td><Td className="min-w-64 text-ink-2 [overflow-wrap:anywhere]">{Object.entries(a.details).map(([k, v]) => `${words(k)}: ${show(v)}`).join("; ") || "-"}</Td></tr>)}</tbody></Table>
          <Pager page={p.page} pageSize={p.page_size} total={p.total} onPage={setPage} /></>
      )}</Async>
    </div>
  );
}

export default function SettingsPage() {
  const admin = useCan("admin");
  return (
    <>
      <PageHeader title="Settings" description="System configuration, users and the audit trail." />
      <Panel><Tabs label="Settings" tabs={[{ id: "system", label: "System", content: <Configuration /> }, ...(admin ? [{ id: "users", label: "Users", content: <Users /> }, { id: "audit", label: "Audit trail", content: <AuditTrail /> }] : [])]} />
        {!admin && <p className="mt-6 text-[13px] text-ink-3">Users and the audit trail are visible to administrators.</p>}</Panel>
    </>
  );
}
