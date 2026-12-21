import { useState } from "react";
import { Download, Eraser } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { PageHeader } from "@/components/ui/PageHeader";
import { useApp } from "@/context/AppContext";
import { useDebounced } from "@/hooks/useDebounced";
import { LogsToolbar } from "./LogsToolbar";
import { LogViewport } from "./LogViewport";
import { useLogs } from "./useLogs";
import { useLogsActions } from "./useLogsActions";

export function LogsPage() {
  const { logPath } = useApp();
  const [filter, setFilter] = useState({ level: "", source: "", search: "" });
  const [live, setLive] = useState(true);
  const search = useDebounced(filter.search, 250);
  const { entries, loading } = useLogs({ level: filter.level, source: filter.source, search }, live);
  const actions = useLogsActions();

  return (
    <div className="space-y-5">
      <PageHeader title="Logs" description="Diagnostics from the supervisor and engines. Secrets are redacted before entries are stored or displayed."
        actions={
          <>
            <Button variant="secondary" size="sm" loading={actions.exporting} onClick={() => void actions.exportLogs()}
              icon={<Download className="size-3.5" aria-hidden="true" />}>Export</Button>
            <Button variant="secondary" size="sm" disabled={entries.length === 0} onClick={() => actions.setClearOpen(true)}
              icon={<Eraser className="size-3.5" aria-hidden="true" />}>Clear</Button>
          </>
        }
      />
      <Card className="flex flex-col overflow-hidden">
        <div className="border-b border-border p-3">
          <LogsToolbar filter={filter} live={live} onChange={(patch) => setFilter((prev) => ({ ...prev, ...patch }))} onLiveChange={setLive} />
        </div>
        <LogViewport entries={entries} loading={loading} live={live} />
        <div className="flex items-center justify-between gap-3 border-t border-border bg-surface-2 px-3.5 py-2 text-[11px] text-faint">
          <span className="shrink-0 tabular-nums">{entries.length} entries · newest at bottom</span>
          <span className="truncate font-mono" title={logPath}>{logPath || "Log file path unavailable"}</span>
        </div>
      </Card>
      <ConfirmDialog open={actions.clearOpen} title="Clear logs?" busy={actions.clearing}
        message="Buffered and on-disk log entries will be permanently removed." confirmLabel="Clear logs"
        onConfirm={() => void actions.clearLogs()} onClose={() => actions.setClearOpen(false)} />
    </div>
  );
}
