import { useApp } from "@/context/AppContext";
import type { PageId } from "@/types/navigation";
import { SidebarBrand } from "./SidebarBrand";
import { SidebarFooter } from "./SidebarFooter";
import { SidebarNav } from "./SidebarNav";

interface SidebarProps {
  page: PageId;
  onNavigate: (page: PageId) => void;
}

export function Sidebar({ page, onNavigate }: SidebarProps) {
  const { version, profileCount, subscriptions } = useApp();

  return (
    <aside className="flex w-56 shrink-0 flex-col border-r border-border bg-surface">
      <SidebarBrand version={version} />
      <SidebarNav page={page} counts={{ profiles: profileCount, subscriptions: subscriptions.length }} onNavigate={onNavigate} />
      <SidebarFooter onOpenDashboard={() => onNavigate("dashboard")} />
    </aside>
  );
}
