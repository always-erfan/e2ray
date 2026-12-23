import { useState } from "react";
import { useToast } from "@/context/ToastContext";
import { LogService } from "@/lib/api";
import { errorMessage, isCancelError } from "@/lib/format";

export function useLogsActions() {
  const toast = useToast();
  const [exporting, setExporting] = useState(false);
  const [clearOpen, setClearOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  const exportLogs = async () => {
    setExporting(true);
    try {
      const path = await LogService.ExportDialog();
      if (path) toast.success(`Logs exported to ${path}`);
    } catch (err) {
      const message = errorMessage(err, "Could not export logs");
      if (!isCancelError(message)) toast.error(message);
    } finally {
      setExporting(false);
    }
  };

  const clearLogs = async () => {
    setClearing(true);
    try {
      await LogService.Clear();
      setClearOpen(false);
      toast.success("Logs cleared");
    } catch (err) {
      toast.error(errorMessage(err, "Could not clear logs"));
    } finally {
      setClearing(false);
    }
  };

  return { exporting, clearOpen, setClearOpen, clearing, exportLogs, clearLogs };
}
