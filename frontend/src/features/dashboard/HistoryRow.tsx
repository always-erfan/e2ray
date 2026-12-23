import type { ConnectionRecord } from "@/lib/api";
import { formatBytes, formatRecordDuration } from "@/lib/format";

export function HistoryRow({ record }: { record: ConnectionRecord }) {
  return (
    <li className="flex items-start justify-between gap-3 py-2.5">
      <div className="min-w-0">
        <p className="truncate text-sm font-medium text-text">{record.profileName || "Unknown profile"}</p>
        <p className="mt-0.5 truncate text-xs text-muted">
          {record.server || "—"} · {record.publicIp || "No public IP"}
        </p>
        {record.error && (
          <p className="mt-0.5 truncate text-xs text-danger" title={record.error}>
            {record.error}
          </p>
        )}
      </div>
      <div className="shrink-0 text-right">
        <p className="text-xs font-medium tabular-nums text-text">{formatRecordDuration(record.startedAt, record.endedAt)}</p>
        <p className="mt-0.5 text-[11px] tabular-nums text-muted">
          ↑ {formatBytes(record.bytesUp)} · ↓ {formatBytes(record.bytesDown)}
        </p>
      </div>
    </li>
  );
}
