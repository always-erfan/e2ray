import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";
import type { BadgeTone } from "@/lib/labels";
import { Card } from "./Card";

const ICON_TONES: Record<BadgeTone, string> = {
  neutral: "bg-surface-2 text-muted",
  primary: "bg-primary-soft text-primary-text",
  success: "bg-success-soft text-success",
  warning: "bg-warning-soft text-warning",
  danger: "bg-danger-soft text-danger",
};

interface StatCardProps {
  label: string;
  value: string;
  hint?: string;
  icon: LucideIcon;
  tone?: BadgeTone;
}

export function StatCard({ label, value, hint, icon: Icon, tone = "neutral" }: StatCardProps) {
  return (
    <Card className="flex flex-col gap-3 p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted">{label}</span>
        <span className={cn("rounded-lg p-1.5", ICON_TONES[tone])}>
          <Icon className="size-4" aria-hidden="true" />
        </span>
      </div>
      <div className="min-w-0">
        <p className="truncate font-display text-lg font-semibold tabular-nums text-text">{value}</p>
        {hint && <p className="mt-0.5 truncate text-xs text-faint">{hint}</p>}
      </div>
    </Card>
  );
}
