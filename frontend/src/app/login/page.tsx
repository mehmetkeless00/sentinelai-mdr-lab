"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter, useSearchParams } from "next/navigation";
import { type FormEvent, Suspense } from "react";
import { Mark } from "@/components/shell";
import { Button, Field, Input } from "@/components/ui";
import { api, message } from "@/lib/api";
import { safeNext } from "@/lib/navigation";
import type { User } from "@/lib/types";

function LoginForm() {
  const router = useRouter();
  const next = safeNext(useSearchParams().get("next"));
  const client = useQueryClient();
  const login = useMutation({
    mutationFn: (body: { username: string; password: string }) => api<User>("/auth/login", { method: "POST", body }),
    onSuccess: (user) => { client.clear(); client.setQueryData(["me"], user); router.replace(next); },
  });
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    login.mutate({ username: String(data.get("username")), password: String(data.get("password")) });
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Username">{(p) => <Input {...p} name="username" autoComplete="username" required autoFocus />}</Field>
      <Field label="Password">{(p) => <Input {...p} name="password" type="password" autoComplete="current-password" required />}</Field>
      {login.error && <p role="alert" className="text-high">{message(login.error)}</p>}
      <Button type="submit" variant="primary" busy={login.isPending} className="w-full">Sign in</Button>
    </form>
  );
}

export default function LoginPage() {
  return (
    <main className="grid min-h-dvh place-items-center px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center gap-3">
          <Mark />
          <div><h1 className="text-lg leading-tight font-semibold">SentinelAI MDR Lab</h1><p className="text-ink-2">Detection and response laboratory</p></div>
        </div>
        <div className="rounded-lg border border-line bg-panel p-5"><Suspense><LoginForm /></Suspense></div>
        <p className="mt-4 text-[13px] text-ink-2">Educational project with synthetic data. The demo users are admin, analyst and viewer. Their passwords are in your local .env file.</p>
      </div>
    </main>
  );
}
