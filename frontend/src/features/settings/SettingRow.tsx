import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";

interface SettingRowProps {
  label: string;
  description?: string;
  icon?: LucideIcon;
  htmlFor?: string;
  children: ReactNode;
}

export function SettingRow({ label, description, icon: Icon, htmlFor, children }: SettingRowProps) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3 py-3.5 first:pt-0 last:pb-0">
      <div className="flex min-w-0 flex-1 basis-56 items-start gap-2.5">
        {Icon && (
          <span className="mt-0.5 shrink-0 rounded-md bg-surface-2 p-1.5 text-muted">
            <Icon className="size-3.5" aria-hidden="true" />
          </span>
        )}
        <div className="min-w-0">
          <label htmlFor={htmlFor} className="block text-sm font-medium text-text">
            {label}
          </label>
          {description && <p className="mt-0.5 max-w-prose text-xs leading-relaxed text-muted">{description}</p>}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-3">{children}</div>
    </div>
  );
}
