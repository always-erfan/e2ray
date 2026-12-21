import { Loader2, Power, PowerOff } from "lucide-react";
import { cn } from "@/lib/cn";
import type { StateMeta } from "@/lib/labels";

interface ConnectButtonProps {
  meta: StateMeta;
  busy: boolean;
  disabled: boolean;
  onClick: () => void;
}

export function ConnectButton({ meta, busy, disabled, onClick }: ConnectButtonProps) {
  const loading = meta.busy || busy;
  const label = meta.busy ? "Cancel connection" : meta.active ? "Disconnect" : "Connect";
  const tone = meta.active
    ? "border-success/50 bg-success-soft text-success"
    : meta.tone === "danger"
      ? "border-danger/40 bg-danger-soft text-danger"
      : "border-border-strong bg-surface-2 text-text hover:border-primary hover:text-primary-text";

  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled || busy}
      aria-label={label}
      title={label}
      aria-busy={loading || undefined}
      className={cn(
        "relative flex size-28 items-center justify-center rounded-full border-2 transition-all duration-200 disabled:cursor-not-allowed disabled:opacity-50",
        tone,
      )}
    >
      {meta.active && !meta.busy && (
        <span className="absolute inset-0 animate-ping-soft rounded-full border-2 border-success/40" aria-hidden="true" />
      )}
      {loading ? (
        <Loader2 className="size-9 animate-spin" aria-hidden="true" />
      ) : meta.active ? (
        <PowerOff className="size-9" aria-hidden="true" />
      ) : (
        <Power className="size-9" aria-hidden="true" />
      )}
    </button>
  );
}
