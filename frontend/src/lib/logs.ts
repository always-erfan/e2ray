import type { LogEntry } from "@/lib/api";

export interface LogFilter {
  level: string;
  source: string;
  search: string;
}

export const LOG_SOURCES = [
  "auth",
  "connection",
  "engine",
  "logs",
  "privilege",
  "profiles",
  "settings",
  "storage",
  "subscriptions",
  "supervisor",
];

export function matchesLogFilter(entry: LogEntry, filter: LogFilter): boolean {
  if (filter.level && filter.level !== "all" && entry.level !== filter.level) return false;
  if (filter.source && filter.source !== "all" && entry.source !== filter.source) return false;
  const needle = filter.search.trim().toLowerCase();
  if (!needle) return true;
  return entry.message.toLowerCase().includes(needle) || entry.source.toLowerCase().includes(needle);
}
