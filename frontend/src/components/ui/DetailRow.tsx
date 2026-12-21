import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

interface DetailRowProps {
  label: string;
  children: ReactNode;
  mono?: boolean;
}

export function DetailRow({ label, children, mono = false }: DetailRowProps) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-border py-2 last:border-b-0">
      <dt className="shrink-0 text-xs text-muted">{label}</dt>
      <dd className={cn("min-w-0 break-words text-right text-xs font-medium text-text", mono && "font-mono text-[11px]")}>
        {children}
      </dd>
    </div>
  );
}
