import { useCallback, useEffect, useState } from "react";
import { useToast } from "@/context/ToastContext";
import { ConnectionService, type ConnectionRecord } from "@/lib/api";
import { compact } from "@/lib/collections";
import { errorMessage } from "@/lib/format";

export function useHistory(state: string) {
  const toast = useToast();
  const [records, setRecords] = useState<ConnectionRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [clearing, setClearing] = useState(false);

  const load = useCallback(async () => {
    try {
      setRecords(compact(await ConnectionService.History(8)));
    } catch {
      // History is best-effort; keep the last snapshot on failure.
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, state]);

  const clear = async (): Promise<boolean> => {
    setClearing(true);
    try {
      await ConnectionService.ClearHistory();
      setRecords([]);
      toast.success("Session history cleared");
      return true;
    } catch (err) {
      toast.error(errorMessage(err, "Could not clear history"));
      return false;
    } finally {
      setClearing(false);
    }
  };

  return { records, loading, clearing, reload: load, clear };
}
