import { Copy } from "lucide-react";
import { IconButton } from "@/components/ui/IconButton";
import { useToast } from "@/context/ToastContext";

interface PathRowProps {
  label: string;
  value: string;
  copyLabel: string;
}

export function PathRow({ label, value, copyLabel }: PathRowProps) {
  const toast = useToast();

  const copy = async () => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      toast.success(copyLabel);
    } catch {
      toast.error("Could not copy to clipboard");
    }
  };

  return (
    <div className="flex items-start justify-between gap-3 rounded-lg border border-border bg-surface-2 px-3 py-2.5">
      <div className="min-w-0">
        <p className="text-[10px] font-medium uppercase tracking-wider text-faint">{label}</p>
        <p className="mt-0.5 break-all font-mono text-[11px] text-text">{value || "Unavailable"}</p>
      </div>
      <IconButton label={`Copy ${label.toLowerCase()}`} size="sm" disabled={!value} onClick={() => void copy()}>
        <Copy className="size-3.5" aria-hidden="true" />
      </IconButton>
    </div>
  );
}
