"use client";

import { useQueryClient } from "@tanstack/react-query";
import {
  Activity, BellRing, BookOpenCheck, FileText, FlaskConical, GitCommitVertical, Grid3x3, LayoutDashboard,
  LogOut, Menu, Radar, ScrollText, Settings, ShieldAlert, X,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { type ReactNode, useState } from "react";
import { api } from "@/lib/api";
import { cn } from "@/lib/cn";
import { words } from "@/lib/format";
import { useUser } from "./session";

const NAV = [
  { group: "Monitor", items: [
    { href: "/", label: "Overview", icon: LayoutDashboard }, { href: "/alerts", label: "Alerts", icon: BellRing },
    { href: "/incidents", label: "Incidents", icon: ShieldAlert }, { href: "/events", label: "Event explorer", icon: Activity },
    { href: "/timeline", label: "Investigation timeline", icon: GitCommitVertical },
  ] },
  { group: "Detect", items: [
    { href: "/rules", label: "Detection rules", icon: ScrollText }, { href: "/mitre", label: "ATT&CK matrix", icon: Grid3x3 },
    { href: "/intel", label: "Threat intelligence", icon: Radar },
  ] },
  { group: "Assist", items: [
    { href: "/analyst", label: "AI analyst", icon: BookOpenCheck }, { href: "/reports", label: "Reports", icon: FileText },
    { href: "/simulation", label: "Simulation lab", icon: FlaskConical }, { href: "/settings", label: "Settings", icon: Settings },
  ] },
];

export function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="size-7" aria-hidden>
      <path d="M3 19h6l3.5-11 5 16 3.5-10H29" fill="none" stroke="var(--color-accent)" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const path = usePathname();
  const router = useRouter();
  const client = useQueryClient();
  const user = useUser();

  async function signOut() {
    await api("/auth/logout", { method: "POST" }).catch(() => undefined);
    client.clear();
    router.replace("/login");
  }

  return (
    <div className="lg:grid lg:grid-cols-[232px_minmax(0,1fr)]">
      <a href="#content" className="sr-only z-50 rounded bg-raised px-3 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2">Skip to content</a>
      <header className="sticky top-0 z-30 flex h-13 items-center justify-between border-b border-line bg-panel px-4 lg:hidden">
        <Link href="/" className="flex items-center gap-2 font-semibold"><Mark /> SentinelAI</Link>
        <button type="button" aria-expanded={open} aria-controls="nav" aria-label={open ? "Close menu" : "Open menu"}
          onClick={() => setOpen(!open)} className="rounded p-2 hover:bg-raised">
          {open ? <X className="size-5" aria-hidden /> : <Menu className="size-5" aria-hidden />}
        </button>
      </header>
      <aside id="nav" className={cn("z-20 flex-col border-line bg-panel max-lg:fixed max-lg:inset-x-0 max-lg:top-13 max-lg:bottom-0 max-lg:overflow-y-auto lg:sticky lg:top-0 lg:flex lg:h-dvh lg:border-r", open ? "flex" : "hidden")}>
        <Link href="/" className="hidden items-center gap-2.5 px-4 py-4 lg:flex">
          <Mark />
          <span className="leading-tight"><span className="block font-semibold">SentinelAI</span><span className="block text-[13px] text-ink-2">MDR Lab</span></span>
        </Link>
        <nav aria-label="Main" className="flex-1 space-y-4 overflow-y-auto px-2 py-3">
          {NAV.map(({ group, items }) => (
            <div key={group}>
              <p className="px-2 pb-1 text-[13px] text-ink-3">{group}</p>
              <ul className="space-y-px">
                {items.map(({ href, label, icon: Icon }) => {
                  const active = href === "/" ? path === "/" : path.startsWith(href);
                  return (
                    <li key={href}>
                      <Link href={href} onClick={() => setOpen(false)} aria-current={active ? "page" : undefined}
                        className={cn("flex items-center gap-2.5 rounded-md px-2 py-1.5", active ? "bg-raised font-medium text-ink" : "text-ink-2 hover:bg-raised/60 hover:text-ink")}>
                        <Icon className={cn("size-4", active && "text-accent-ink")} aria-hidden /> {label}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>
        <div className="border-t border-line p-3">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0 leading-tight">
              <p className="truncate font-medium">{user.display_name}</p>
              <p className="text-[13px] text-ink-2">{words(user.role)}</p>
            </div>
            <button type="button" onClick={signOut} aria-label="Sign out" title="Sign out" className="rounded p-2 text-ink-2 hover:bg-raised hover:text-ink">
              <LogOut className="size-4" aria-hidden />
            </button>
          </div>
          <p className="mt-2 text-[13px] text-ink-3">Synthetic data. Times in UTC.</p>
        </div>
      </aside>
      <main id="content" className="mx-auto min-h-dvh w-full max-w-[1480px] min-w-0 px-4 py-5 sm:px-6">{children}</main>
    </div>
  );
}
