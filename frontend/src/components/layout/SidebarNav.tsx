import { cn } from "@/lib/cn";
import type { PageId } from "@/types/navigation";
import { NAV_ITEMS } from "./navItems";

interface SidebarNavProps {
  page: PageId;
  counts: Partial<Record<PageId, number>>;
  onNavigate: (page: PageId) => void;
}

export function SidebarNav({ page, counts, onNavigate }: SidebarNavProps) {
  return (
    <nav aria-label="Primary" className="flex-1 space-y-1 overflow-y-auto p-3">
      {NAV_ITEMS.map((item) => {
        const active = page === item.id;
        const count = counts[item.id] ?? 0;
        return (
          <button
            key={item.id}
            type="button"
            aria-current={active ? "page" : undefined}
            onClick={() => onNavigate(item.id)}
            className={cn(
              "flex h-9 w-full items-center gap-2.5 rounded-lg px-2.5 text-sm font-medium transition-colors duration-150",
              active ? "bg-primary-soft text-primary-text" : "text-muted hover:bg-surface-2 hover:text-text",
            )}
          >
            <item.icon className="size-4 shrink-0" aria-hidden="true" />
            <span className="truncate">{item.label}</span>
            {count > 0 && (
              <span className="ml-auto rounded-full bg-surface-3 px-1.5 text-[10px] font-semibold tabular-nums text-muted">
                {count}
              </span>
            )}
          </button>
        );
      })}
    </nav>
  );
}
