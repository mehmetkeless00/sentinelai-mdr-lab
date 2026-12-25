import { type ReactNode, Suspense } from "react";
import { SessionGate } from "@/components/session";
import { Shell } from "@/components/shell";
import { Loading } from "@/components/ui";

export default function AppLayout({ children }: { children: ReactNode }) {
  return <SessionGate><Shell><Suspense fallback={<Loading />}>{children}</Suspense></Shell></SessionGate>;
}
