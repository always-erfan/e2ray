import { LayoutDashboard, Rss, ScrollText, Settings, ShieldCheck, type LucideIcon } from "lucide-react";
import type { PageId } from "@/types/navigation";

export interface NavItem {
  id: PageId;
  label: string;
  icon: LucideIcon;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "profiles", label: "Profiles", icon: ShieldCheck },
  { id: "subscriptions", label: "Subscriptions", icon: Rss },
  { id: "logs", label: "Logs", icon: ScrollText },
  { id: "settings", label: "Settings", icon: Settings },
];
