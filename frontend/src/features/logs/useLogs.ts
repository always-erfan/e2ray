import { useCallback, useEffect, useRef, useState } from "react";
import { useWailsEvent } from "@/hooks/useWailsEvent";
import { LogService, type LogEntry } from "@/lib/api";
import { compact } from "@/lib/collections";
import { matchesLogFilter, type LogFilter } from "@/lib/logs";

const LIMIT = 500;

export function useLogs(filter: LogFilter, live: boolean) {
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const filterRef = useRef(filter);
  const liveRef = useRef(live);
  filterRef.current = filter;
  liveRef.current = live;

  const load = useCallback(async () => {
    try {
      setEntries(compact(await LogService.Query(filter.level, filter.source, filter.search, LIMIT)));
    } catch {
      // Keep the current buffer if the query fails.
    } finally {
      setLoading(false);
    }
  }, [filter.level, filter.source, filter.search]);

  useEffect(() => {
    void load();
  }, [load]);

  useWailsEvent<LogEntry>("log:entry", (entry) => {
    if (!liveRef.current || !matchesLogFilter(entry, filterRef.current)) return;
    setEntries((prev) => (prev.some((item) => item.id === entry.id) ? prev : [...prev, entry].slice(-LIMIT)));
  });
  useWailsEvent<boolean>("logs:cleared", () => setEntries([]));

  return { entries, loading };
}
