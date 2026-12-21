import { useEffect } from "react";
import { AlertCircle, CheckCircle2, Info, X } from "lucide-react";
import type { ToastItemModel, ToastTone } from "@/types/toast";
import { cn } from "@/lib/cn";

const STYLES: Record<ToastTone, string> = {
  success: "text-success",
  error: "text-danger",
  info: "text-primary-text",
};

const ICONS = {
  success: CheckCircle2,
  error: AlertCircle,
  info: Info,
};

function ToastItem({ toast, onDismiss }: { toast: ToastItemModel; onDismiss: (id: number) => void }) {
  const Icon = ICONS[toast.tone];
  useEffect(() => {
    const timer = window.setTimeout(() => onDismiss(toast.id), toast.tone === "error" ? 6000 : 3500);
    return () => window.clearTimeout(timer);
  }, [toast, onDismiss]);

  return (
    <div
      role={toast.tone === "error" ? "alert" : "status"}
      className="pointer-events-auto flex w-80 max-w-[calc(100vw-2rem)] items-start gap-2.5 rounded-xl border border-border bg-surface px-3.5 py-3 shadow-xl"
    >
      <Icon className={cn("mt-0.5 size-4 shrink-0", STYLES[toast.tone])} aria-hidden="true" />
      <p className="min-w-0 flex-1 break-words text-sm leading-snug text-text">{toast.message}</p>
      <button
        type="button"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(toast.id)}
        className="rounded-md p-0.5 text-faint transition-colors hover:text-text"
      >
        <X className="size-3.5" aria-hidden="true" />
      </button>
    </div>
  );
}

export function ToastViewport({ toasts, onDismiss }: { toasts: ToastItemModel[]; onDismiss: (id: number) => void }) {
  return (
    <div aria-live="polite" className="pointer-events-none fixed bottom-4 right-4 z-[70] flex flex-col items-end gap-2">
      {toasts.map((toast) => (
        <ToastItem key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
