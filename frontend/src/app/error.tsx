"use client";

import { Button } from "@/components/ui";

export default function ErrorPage({ reset }: { reset: () => void }) {
  return (
    <main className="grid min-h-dvh place-items-center text-center">
      <div>
        <h1 className="text-xl font-semibold">This page could not be shown</h1>
        <p className="mt-1 mb-4 text-ink-2">An unexpected error happened in the interface. Your data is not affected.</p>
        <Button onClick={reset}>Try again</Button>
      </div>
    </main>
  );
}
