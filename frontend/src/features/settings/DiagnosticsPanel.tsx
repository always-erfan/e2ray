import { RefreshCw, ShieldCheck } from "lucide-react";
import { Card } from "@/components/ui/Card";
import { IconButton } from "@/components/ui/IconButton";
import { SectionHeader } from "@/components/ui/SectionHeader";
import type { DiagnosticsReport } from "@/lib/api";
import { DiagnosticCheckRow } from "./DiagnosticCheckRow";
import { DiagnosticsFacts } from "./DiagnosticsFacts";

interface DiagnosticsPanelProps {
  diagnostics: DiagnosticsReport;
  onRefresh: () => void;
}

export function DiagnosticsPanel({ diagnostics, onRefresh }: DiagnosticsPanelProps) {
  const checks = diagnostics.checks ?? [];

  return (
    <Card className="p-5">
      <SectionHeader
        title="Diagnostics"
        description="Readiness checks for privileges, engines and host networking."
        icon={ShieldCheck}
        action={
          <IconButton label="Refresh diagnostics" size="sm" onClick={onRefresh}>
            <RefreshCw className="size-3.5" aria-hidden="true" />
          </IconButton>
        }
      />
      <div className="mt-4">
        <DiagnosticsFacts diagnostics={diagnostics} />
      </div>
      {checks.length > 0 && (
        <ul className="mt-4 divide-y divide-border rounded-lg border border-border">
          {checks.map((check) => (
            <DiagnosticCheckRow key={check.name} check={check} />
          ))}
        </ul>
      )}
    </Card>
  );
}
