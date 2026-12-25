import "@fontsource-variable/ibm-plex-sans";
import "@fontsource/ibm-plex-mono/400.css";
import "./globals.css";
import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";
import { Providers } from "@/components/providers";

export const metadata: Metadata = {
  title: { default: "SentinelAI MDR Lab", template: "%s | SentinelAI MDR Lab" },
  description: "Educational detection and response laboratory with synthetic data.",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // Render per request: the CSP nonce from proxy.ts must reach every script tag.
  await connection();
  return (
    <html lang="en">
      <body><Providers>{children}</Providers></body>
    </html>
  );
}
