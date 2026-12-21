import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import type { DiagnosticCheck } from "@/lib/api";
import { cn } from "@/lib/cn";

const ICONS = { pass: CheckCircle2, warn: AlertTriangle, fail: XCircle };
const TONES = { pass: "text-success", warn: "text-warning", fail: "text-danger" };

export function DiagnosticCheckRow({ check }: { check: DiagnosticCheck }) {
  const key = (check.status in ICONS ? check.status : "warn") as keyof typeof ICONS;
  const Icon = ICONS[key];

  return (
    <li className="flex items-start gap-2.5 px-3 py-2.5">
      <Icon className={cn("mt-0.5 size-4 shrink-0", TONES[key])} aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <span className="text-xs font-semibold text-text">{check.name}</span>
          <span className="break-words text-xs text-muted">{check.message}</span>
        </div>
        {check.hint && <p className="mt-0.5 text-xs leading-relaxed text-faint">{check.hint}</p>}
      </div>
    </li>
  );
}
