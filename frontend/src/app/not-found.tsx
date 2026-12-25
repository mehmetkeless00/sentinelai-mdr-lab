import Link from "next/link";

export default function NotFound() {
  return (
    <main className="grid min-h-dvh place-items-center text-center">
      <div>
        <h1 className="text-xl font-semibold">Page not found</h1>
        <p className="mt-1 text-ink-2">The address may be wrong or the item was removed.</p>
        <Link href="/" className="mt-4 inline-block text-accent-ink underline">Go to the overview</Link>
      </div>
    </main>
  );
}
