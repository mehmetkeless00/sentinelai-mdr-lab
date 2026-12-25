"use client";

import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { type ReactNode, useState } from "react";
import { Toaster, toast } from "sonner";
import { ApiError, message } from "@/lib/api";

function makeClient(): QueryClient {
  const expired = (error: unknown) => {
    if (error instanceof ApiError && error.status === 401) void client.invalidateQueries({ queryKey: ["me"] });
  };
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({ onError: (error, q) => { if (q.queryKey[0] !== "me") expired(error); } }),
    mutationCache: new MutationCache({ onError: (error) => { expired(error); toast.error(message(error)); } }),
    defaultOptions: {
      queries: {
        staleTime: 5_000,
        refetchOnWindowFocus: true,
        retry: (n, error) => !(error instanceof ApiError && error.status >= 400 && error.status < 500) && n < 2,
      },
    },
  });
  return client;
}

export function Providers({ children }: { children: ReactNode }) {
  const [client] = useState(makeClient);
  return (
    <QueryClientProvider client={client}>
      {children}
      <Toaster theme="dark" position="bottom-right" toastOptions={{ style: { background: "var(--color-raised)", border: "1px solid var(--color-line-strong)", color: "var(--color-ink)" } }} />
    </QueryClientProvider>
  );
}
