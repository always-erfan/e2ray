function parseDate(value?: string | null): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  const digits = index === 0 || value >= 100 ? 0 : 1;
  return `${value.toFixed(digits)} ${units[index]}`;
}

export function formatRate(bytesPerSecond: number): string {
  return `${formatBytes(bytesPerSecond)}/s`;
}

export function formatDuration(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(Number.isFinite(totalSeconds) ? totalSeconds : 0));
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const seconds = safe % 60;
  const mm = String(minutes).padStart(2, "0");
  const ss = String(seconds).padStart(2, "0");
  return hours > 0 ? `${hours}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function formatDateTime(value?: string | null): string {
  const date = parseDate(value);
  if (!date) return "—";
  return date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function formatClock(value?: string | null): string {
  const date = parseDate(value);
  if (!date) return "--:--:--";
  return date.toLocaleTimeString(undefined, { hour12: false });
}

export function formatRelative(value?: string | null): string {
  const date = parseDate(value);
  if (!date) return "Never";
  const seconds = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 86400 * 30) return `${Math.floor(seconds / 86400)}d ago`;
  return formatDateTime(value);
}

export function formatRecordDuration(startedAt: string, endedAt?: string | null): string {
  const start = parseDate(startedAt);
  if (!start) return "—";
  const end = parseDate(endedAt) ?? new Date();
  return formatDuration((end.getTime() - start.getTime()) / 1000);
}

export function maskUrl(raw?: string | null): string {
  if (!raw) return "•••";
  try {
    const url = new URL(raw);
    const path = url.pathname && url.pathname !== "/" ? "/•••" : "";
    return `${url.protocol}//${url.host}${path}`;
  } catch {
    return "•••";
  }
}

export function formatMinutes(minutes: number): string {
  if (!Number.isFinite(minutes) || minutes <= 0) return "—";
  if (minutes < 60) return `${Math.round(minutes)}m`;
  if (minutes < 1440) {
    const hours = minutes / 60;
    return `${Number.isInteger(hours) ? hours : hours.toFixed(1)}h`;
  }
  const days = minutes / 1440;
  return `${Number.isInteger(days) ? days : days.toFixed(1)}d`;
}

export function formatRemaining(expiresAt?: string | null, nowMs = Date.now()): number {
  const date = parseDate(expiresAt);
  if (!date) return 0;
  return Math.max(0, Math.ceil((date.getTime() - nowMs) / 1000));
}

export function formatCountdown(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const mm = String(Math.floor(safe / 60)).padStart(2, "0");
  const ss = String(safe % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function errorMessage(err: unknown, fallback = "Unexpected error"): string {
  if (typeof err === "string" && err.trim()) return err.replace(/^Error:\s*/i, "").trim();
  if (err instanceof Error && err.message) return err.message;
  if (err && typeof err === "object" && "message" in err) {
    const message = String((err as { message?: unknown }).message ?? "");
    if (message) return message;
  }
  return fallback;
}

export function isCancelError(message: string): boolean {
  return /cancel|no file selected|dialog.*closed/i.test(message);
}
