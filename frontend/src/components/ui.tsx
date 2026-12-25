"use client";

/* Small component set in the style of shadcn/ui: Radix primitives, cva variants, local code. */

import { type VariantProps, cva } from "class-variance-authority";
import { AlertTriangle, ChevronLeft, ChevronRight, Inbox, Loader2, X } from "lucide-react";
import Link from "next/link";
import { Dialog as RadixDialog, Tabs as RadixTabs } from "radix-ui";
import { type ComponentProps, type ReactNode, useId } from "react";
import { message } from "@/lib/api";
import { cn } from "@/lib/cn";
import { count } from "@/lib/format";

const button = cva(
  "inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-md font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        primary: "bg-[#2370cd] text-white hover:bg-accent",
        outline: "border border-line-strong bg-raised hover:border-ink-3",
        ghost: "text-ink-2 hover:bg-raised hover:text-ink",
        danger: "border border-critical/60 bg-critical/10 text-ink hover:bg-critical/25",
      },
      size: { md: "h-9 px-3.5", sm: "h-8 px-2.5 text-[13px]", icon: "size-9" },
    },
    defaultVariants: { variant: "outline", size: "md" },
  },
);

export function Button({
  variant, size, busy, className, children, disabled, type = "button", ...props
}: ComponentProps<"button"> & VariantProps<typeof button> & { busy?: boolean }) {
  return (
    <button type={type} className={cn(button({ variant, size }), className)}
      disabled={disabled || busy} aria-busy={busy || undefined} {...props}>
      {busy && <Loader2 className="animate-spin" aria-hidden />}
      {children}
    </button>
  );
}

export function LinkButton({ variant, size, className, ...props }: ComponentProps<typeof Link> & VariantProps<typeof button>) {
  return <Link className={cn(button({ variant, size }), className)} {...props} />;
}

/** A real link, so the browser handles the download and the session cookie. */
export function DownloadButton({ variant, size, className, ...props }: ComponentProps<"a"> & VariantProps<typeof button>) {
  return <a download className={cn(button({ variant, size }), className)} {...props} />;
}

export function Panel({ title, action, children, className, bodyClass, note }: {
  title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; bodyClass?: string; note?: ReactNode;
}) {
  return (
    <section className={cn("min-w-0 rounded-lg border border-line bg-panel", className)}>
      {(title || action) && (
        <header className="flex min-h-12 flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-2">
          <div>
            <h2 className="font-semibold">{title}</h2>
            {note && <p className="text-[13px] text-ink-2">{note}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={cn("p-4", bodyClass)}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, description, action, back }: {
  title: ReactNode; description?: ReactNode; action?: ReactNode; back?: { href: string; label: string };
}) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        {back && (
          <Link href={back.href} className="mb-1 inline-flex items-center gap-1 text-[13px] text-ink-2 hover:text-ink">
            <ChevronLeft className="size-3.5" aria-hidden /> {back.label}
          </Link>
        )}
        <h1 className="text-xl font-semibold tracking-tight [overflow-wrap:anywhere]">{title}</h1>
        {description && <p className="mt-0.5 max-w-3xl text-ink-2">{description}</p>}
      </div>
      {action && <div className="flex flex-wrap items-center gap-2">{action}</div>}
    </div>
  );
}

const field =
  "w-full rounded-md border border-line-strong bg-page px-3 text-ink placeholder:text-ink-3 focus:border-accent focus:outline-none focus-visible:outline-2 disabled:opacity-60 aria-[invalid=true]:border-critical";

export const Input = ({ className, ...props }: ComponentProps<"input">) => (
  <input className={cn(field, "h-9", className)} {...props} />
);
export const Textarea = ({ className, ...props }: ComponentProps<"textarea">) => (
  <textarea className={cn(field, "min-h-20 py-2", className)} {...props} />
);
export const Select = ({ className, children, ...props }: ComponentProps<"select">) => (
  <select className={cn(field, "h-9 pr-8", className)} {...props}>{children}</select>
);

export function Field({ label, hint, error, children }: {
  label: string; hint?: ReactNode; error?: string;
  children: (props: { id: string; "aria-describedby"?: string; "aria-invalid"?: boolean }) => ReactNode;
}) {
  const id = useId();
  const described = error || hint ? `${id}-note` : undefined;
  return (
    <div className="space-y-1">
      <label htmlFor={id} className="block text-[13px] font-medium text-ink-2">{label}</label>
      {children({ id, "aria-describedby": described, "aria-invalid": error ? true : undefined })}
      {(error || hint) && (
        <p id={described} className={cn("text-[13px]", error ? "text-high" : "text-ink-3")}>{error ?? hint}</p>
      )}
    </div>
  );
}

export function Dialog({ open, onOpenChange, title, description, children }: {
  open: boolean; onOpenChange: (open: boolean) => void; title: string; description?: string; children: ReactNode;
}) {
  return (
    <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="fixed inset-0 z-40 bg-black/65" />
        <RadixDialog.Content
          className="fixed top-1/2 left-1/2 z-50 max-h-[88dvh] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-lg border border-line-strong bg-panel p-5 focus:outline-none"
          {...(description ? {} : { "aria-describedby": undefined })}
        >
          <div className="mb-4 flex items-start justify-between gap-4">
            <div>
              <RadixDialog.Title className="text-base font-semibold">{title}</RadixDialog.Title>
              {description && <RadixDialog.Description className="mt-1 text-ink-2">{description}</RadixDialog.Description>}
            </div>
            <RadixDialog.Close aria-label="Close" className="rounded p-1 text-ink-2 hover:bg-raised hover:text-ink">
              <X className="size-4" aria-hidden />
            </RadixDialog.Close>
          </div>
          {children}
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  );
}

export function Tabs({ tabs, label }: { tabs: { id: string; label: ReactNode; content: ReactNode }[]; label: string }) {
  return (
    <RadixTabs.Root defaultValue={tabs[0]?.id}>
      <RadixTabs.List aria-label={label} className="mb-4 flex gap-1 overflow-x-auto border-b border-line">
        {tabs.map((t) => (
          <RadixTabs.Trigger key={t.id} value={t.id}
            className="-mb-px shrink-0 border-b-2 border-transparent px-3 py-2 font-medium text-ink-2 hover:text-ink data-[state=active]:border-accent data-[state=active]:text-ink">
            {t.label}
          </RadixTabs.Trigger>
        ))}
      </RadixTabs.List>
      {tabs.map((t) => (
        <RadixTabs.Content key={t.id} value={t.id} className="focus-visible:outline-offset-4">{t.content}</RadixTabs.Content>
      ))}
    </RadixTabs.Root>
  );
}

export const Skeleton = ({ className }: { className?: string }) => (
  <div className={cn("animate-pulse rounded-md bg-raised", className)} aria-hidden />
);

export function Loading({ rows = 6 }: { rows?: number }) {
  return (
    <div role="status" className="space-y-2.5">
      <span className="sr-only">Loading</span>
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-9" />)}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-1.5 px-4 py-10 text-center">
      <Inbox className="size-6 text-ink-3" aria-hidden />
      <p className="font-medium">{title}</p>
      {children && <div className="max-w-md text-ink-2">{children}</div>}
    </div>
  );
}

export function Failure({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div role="alert" className="flex flex-col items-center gap-2 px-4 py-10 text-center">
      <AlertTriangle className="size-6 text-high" aria-hidden />
      <p className="max-w-md">{message(error)}</p>
      {retry && <Button size="sm" onClick={retry}>Try again</Button>}
    </div>
  );
}

/** One place for the loading, error and data states of a query. */
export function Async<T>({ query, children, rows }: {
  query: { data: T | undefined; error: unknown; isPending: boolean; refetch: () => unknown };
  children: (data: T) => ReactNode; rows?: number;
}) {
  if (query.data !== undefined) return <>{children(query.data)}</>;
  if (query.isPending) return <Loading rows={rows} />;
  return <Failure error={query.error} retry={() => void query.refetch()} />;
}

export function Pager({ page, pageSize, total, onPage }: {
  page: number; pageSize: number; total: number; onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total ? (page - 1) * pageSize + 1 : 0;
  return (
    <nav aria-label="Pagination" className="flex items-center justify-between gap-3 border-t border-line px-4 py-2.5 text-ink-2">
      <span className="tnum">{count(from)} to {count(Math.min(page * pageSize, total))} of {count(total)}</span>
      <div className="flex gap-1.5">
        <Button size="sm" onClick={() => onPage(page - 1)} disabled={page <= 1}><ChevronLeft aria-hidden /> Previous</Button>
        <Button size="sm" onClick={() => onPage(page + 1)} disabled={page >= pages}>Next <ChevronRight aria-hidden /></Button>
      </div>
    </nav>
  );
}

export const Table = ({ children, label }: { children: ReactNode; label: string }) => (
  <div className="relative overflow-x-auto" tabIndex={0} role="region" aria-label={label}>
    <table className="w-full border-collapse text-left">{children}</table>
  </div>
);
export const Th = ({ className, ...props }: ComponentProps<"th">) => (
  <th scope="col" className={cn("border-b border-line px-4 py-2 text-[13px] font-medium whitespace-nowrap text-ink-2", className)} {...props} />
);
export const Td = ({ className, ...props }: ComponentProps<"td">) => (
  <td className={cn("border-b border-line/60 px-4 py-2.5 align-top", className)} {...props} />
);

/** Sortable column header, announced to screen readers through aria-sort. */
export function SortTh({ id, sort, order, onSort, children, className }: {
  id: string; sort: string; order: string; onSort: (sort: string, order: string) => void; children: ReactNode; className?: string;
}) {
  const active = sort === id;
  return (
    <Th className={className} aria-sort={active ? (order === "asc" ? "ascending" : "descending") : "none"}>
      <button type="button" className="inline-flex items-center gap-1 hover:text-ink"
        onClick={() => onSort(id, active && order === "desc" ? "asc" : "desc")}>
        {children}<span aria-hidden className={active ? "text-ink" : "text-ink-3"}>{active ? (order === "asc" ? "↑" : "↓") : "↕"}</span>
      </button>
    </Th>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(6.5rem,auto)_1fr] gap-x-4 gap-y-1.5">
      {items.map(([term, value]) => (
        <div key={term} className="contents">
          <dt className="text-ink-2">{term}</dt>
          <dd className="min-w-0 [overflow-wrap:anywhere]">{value ?? "-"}</dd>
        </div>
      ))}
    </dl>
  );
}
