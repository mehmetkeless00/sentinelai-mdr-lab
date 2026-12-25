"use client";

import { useQuery } from "@tanstack/react-query";
import { useRouter } from "next/navigation";
import { type ReactNode, createContext, useContext, useEffect } from "react";
import { ApiError, api } from "@/lib/api";
import type { Role, User } from "@/lib/types";
import { Failure } from "./ui";

const Session = createContext<User | null>(null);
const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

export function useUser(): User {
  const user = useContext(Session);
  if (!user) throw new Error("useUser needs SessionGate");
  return user;
}

/** Hides controls the user cannot use. The API enforces the same rule on every request. */
export const useCan = (role: Role) => RANK[useUser().role] >= RANK[role];

export function SessionGate({ children }: { children: ReactNode }) {
  const router = useRouter();
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<User>("/auth/me"), retry: false, staleTime: 60_000 });
  const signedOut = me.error instanceof ApiError && me.error.status === 401;
  useEffect(() => {
    if (signedOut) {
      const next = window.location.pathname + window.location.search;
      router.replace(next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`);
    }
  }, [signedOut, router]);
  if (me.data && !signedOut) return <Session.Provider value={me.data}>{children}</Session.Provider>;
  if (me.error && !signedOut) return <main className="grid min-h-dvh place-items-center"><Failure error={me.error} retry={() => void me.refetch()} /></main>;
  return <main className="grid min-h-dvh place-items-center text-ink-2" role="status">Loading SentinelAI</main>;
}
