import { Moon, Sun } from "lucide-react";
import { IconButton } from "@/components/ui/IconButton";
import { useApp } from "@/context/AppContext";
import { useResolvedTheme } from "@/hooks/useResolvedTheme";
import { cn } from "@/lib/cn";
import { stateMeta } from "@/lib/labels";

const DOT_TONES: Record<string, string> = {
  neutral: "bg-faint",
  primary: "bg-primary",
  success: "bg-success",
  warning: "bg-warning",
  danger: "bg-danger",
};

interface SidebarFooterProps {
  onOpenDashboard: () => void;
}

export function SidebarFooter({ onOpenDashboard }: SidebarFooterProps) {
  const { status, settings, updateSettings } = useApp();
  const meta = stateMeta(status.state);
  const resolved = useResolvedTheme(settings.theme);

  return (
    <div className="space-y-2 border-t border-border p-3">
      <button
        type="button"
        onClick={onOpenDashboard}
        className="flex w-full items-center gap-2 rounded-lg px-1.5 py-1.5 text-left transition-colors hover:bg-surface-2"
      >
        <span className={cn("size-2 shrink-0 rounded-full", DOT_TONES[meta.tone])} aria-hidden="true" />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-xs font-medium text-text">{meta.label}</span>
          <span className="block truncate text-[11px] text-faint">{status.profileName || "No active profile"}</span>
        </span>
      </button>
      <IconButton
        label={resolved === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        size="sm"
        variant="secondary"
        className="w-full"
        onClick={() => void updateSettings({ theme: resolved === "dark" ? "light" : "dark" })}
      >
        {resolved === "dark" ? <Sun className="size-4" aria-hidden="true" /> : <Moon className="size-4" aria-hidden="true" />}
      </IconButton>
    </div>
  );
}
