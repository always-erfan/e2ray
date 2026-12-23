import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { Card } from "@/components/ui/Card";
import { cn } from "@/lib/cn";

interface SettingsSectionProps {
  title: string;
  description?: string;
  icon: LucideIcon;
  children: ReactNode;
  className?: string;
}

export function SettingsSection({ title, description, icon: Icon, children, className }: SettingsSectionProps) {
  return (
    <Card className={cn("flex flex-col", className)}>
      <div className="flex items-start gap-2.5 border-b border-border px-4 py-3.5">
        <span className="mt-0.5 shrink-0 rounded-lg bg-primary-soft p-1.5 text-primary-text">
          <Icon className="size-4" aria-hidden="true" />
        </span>
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-text">{title}</h2>
          {description && <p className="mt-0.5 text-xs leading-relaxed text-muted">{description}</p>}
        </div>
      </div>
      <div className="flex-1 divide-y divide-border px-4 py-3.5">{children}</div>
    </Card>
  );
}
