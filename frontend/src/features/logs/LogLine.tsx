import { Badge } from "@/components/ui/Badge";
import type { LogEntry } from "@/lib/api";
import { formatClock } from "@/lib/format";
import { logLevelTone } from "@/lib/labels";

export function LogLine({ entry }: { entry: LogEntry }) {
  const fields = Object.entries(entry.fields ?? {}).filter(([, value]) => value !== "");

  return (
    <div className="grid grid-cols-[auto_auto_auto_minmax(0,1fr)] items-start gap-2 border-b border-border px-3 py-1.5 font-mono text-[11px] leading-relaxed last:border-b-0 hover:bg-surface-2">
      <span className="tabular-nums text-faint">{formatClock(entry.time)}</span>
      <Badge tone={logLevelTone(entry.level)} className="w-12 justify-center uppercase">
        {entry.level}
      </Badge>
      <span className="max-w-28 truncate text-muted" title={entry.source}>
        {entry.source}
      </span>
      <div className="min-w-0 break-words text-text">
        {entry.message}
        {fields.length > 0 && (
          <span className="ml-2 text-faint">
            {fields.map(([key, value]) => `${key}=${value}`).join(" ")}
          </span>
        )}
      </div>
    </div>
  );
}
