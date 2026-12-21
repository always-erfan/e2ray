import { useEffect, useRef } from "react";
import { ScrollText } from "lucide-react";
import { Spinner } from "@/components/ui/Spinner";
import type { LogEntry } from "@/lib/api";
import { LogLine } from "./LogLine";

interface LogViewportProps {
  entries: LogEntry[];
  loading: boolean;
  live: boolean;
}

export function LogViewport({ entries, loading, live }: LogViewportProps) {
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (live && scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [entries, live]);

  return (
    <div ref={scrollRef} className="scrollbar-thin h-[calc(100vh-19rem)] min-h-72 overflow-y-auto bg-surface">
      {loading && entries.length === 0 ? (
        <Spinner className="py-14" label="Loading logs" />
      ) : entries.length === 0 ? (
        <div className="flex h-full flex-col items-center justify-center gap-2 p-8 text-center">
          <ScrollText className="size-6 text-faint" aria-hidden="true" />
          <p className="text-sm font-medium text-muted">No log entries match</p>
          <p className="max-w-xs text-xs leading-relaxed text-faint">
            Adjust the level, source or search filter, or wait for new events while live tail is on.
          </p>
        </div>
      ) : (
        entries.map((entry) => <LogLine key={entry.id} entry={entry} />)
      )}
    </div>
  );
}
