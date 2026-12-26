import type { NextConfig } from "next";

const config: NextConfig = {
  output: "standalone",
  turbopack: { root: import.meta.dirname },
  poweredByHeader: false,
  agentRules: false, // `next dev` would otherwise write an AGENTS.md into the repository
  // The UI uses no remote or optimised images; this removes an attack surface.
  images: { unoptimized: true },
  // Uploads pass through src/proxy.ts. The API enforces its own 10 MB file limit; this leaves
  // room for the multipart envelope, so the API and not the proxy answers an oversized file.
  // agentUpgrade would write upgrade reminders to AGENTS.md on every `next dev`.
  experimental: { proxyClientMaxBodySize: "12mb", agentUpgrade: false },
};

export default config;
