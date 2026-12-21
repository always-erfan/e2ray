import { useState } from "react";
import { Clock, RefreshCw, Trash2 } from "lucide-react";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Card } from "@/components/ui/Card";
import { IconButton } from "@/components/ui/IconButton";
import { SectionHeader } from "@/components/ui/SectionHeader";
import { useApp } from "@/context/AppContext";
import { HistoryList } from "./HistoryList";
import { useHistory } from "./useHistory";

export function HistoryCard() {
  const { status } = useApp();
  const history = useHistory(status.state);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const confirmClear = async () => {
    if (await history.clear()) setConfirmOpen(false);
  };

  return (
    <Card className="flex flex-col p-5">
      <SectionHeader
        title="Recent sessions"
        icon={Clock}
        action={
          <div className="flex items-center gap-1">
            <IconButton label="Refresh history" size="sm" onClick={() => void history.reload()}>
              <RefreshCw className="size-3.5" aria-hidden="true" />
            </IconButton>
            <IconButton label="Clear history" size="sm" disabled={history.records.length === 0} onClick={() => setConfirmOpen(true)}>
              <Trash2 className="size-3.5" aria-hidden="true" />
            </IconButton>
          </div>
        }
      />
      <HistoryList records={history.records} loading={history.loading} />
      <ConfirmDialog
        open={confirmOpen}
        title="Clear session history?"
        message="All stored connection records will be removed from the local database."
        confirmLabel="Clear history"
        busy={history.clearing}
        onConfirm={() => void confirmClear()}
        onClose={() => setConfirmOpen(false)}
      />
    </Card>
  );
}
