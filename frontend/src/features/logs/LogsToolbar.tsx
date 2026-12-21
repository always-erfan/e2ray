import { Search } from "lucide-react";
import { Input } from "@/components/ui/Input";
import { Select } from "@/components/ui/Select";
import { Switch } from "@/components/ui/Switch";
import { LOG_SOURCES, type LogFilter } from "@/lib/logs";

interface LogsToolbarProps {
  filter: LogFilter;
  live: boolean;
  onChange: (patch: Partial<LogFilter>) => void;
  onLiveChange: (live: boolean) => void;
}

export function LogsToolbar({ filter, live, onChange, onLiveChange }: LogsToolbarProps) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select
        aria-label="Filter by level"
        value={filter.level}
        onChange={(event) => onChange({ level: event.target.value })}
        className="w-32!"
      >
        <option value="">All levels</option>
        <option value="debug">Debug</option>
        <option value="info">Info</option>
        <option value="warn">Warn</option>
        <option value="error">Error</option>
      </Select>
      <Select
        aria-label="Filter by source"
        value={filter.source}
        onChange={(event) => onChange({ source: event.target.value })}
        className="w-40!"
      >
        <option value="">All sources</option>
        {LOG_SOURCES.map((source) => (
          <option key={source} value={source}>
            {source}
          </option>
        ))}
      </Select>
      <div className="relative min-w-48 flex-1">
        <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-faint" aria-hidden="true" />
        <Input
          aria-label="Search logs"
          placeholder="Search messages…"
          value={filter.search}
          onChange={(event) => onChange({ search: event.target.value })}
          className="pl-8"
          spellCheck={false}
        />
      </div>
      <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-2 px-2.5 py-1.5">
        <Switch checked={live} onChange={onLiveChange} label="Toggle live tail" />
        <span className="text-xs font-medium text-muted">Live tail</span>
      </div>
    </div>
  );
}
