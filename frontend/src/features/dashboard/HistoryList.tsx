import { Spinner } from "@/components/ui/Spinner";
import type { ConnectionRecord } from "@/lib/api";
import { HistoryRow } from "./HistoryRow";

interface HistoryListProps {
  records: ConnectionRecord[];
  loading: boolean;
}

export function HistoryList({ records, loading }: HistoryListProps) {
  if (loading) return <Spinner className="flex-1 py-10" label="Loading history" />;

  if (records.length === 0) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center py-8 text-center">
        <p className="text-sm font-medium text-muted">No sessions recorded yet</p>
        <p className="mt-1 max-w-xs text-xs leading-relaxed text-faint">
          Completed connections appear here with duration and traffic totals.
        </p>
      </div>
    );
  }

  return (
    <ul className="mt-3 divide-y divide-border">
      {records.map((record) => (
        <HistoryRow key={record.id} record={record} />
      ))}
    </ul>
  );
}
