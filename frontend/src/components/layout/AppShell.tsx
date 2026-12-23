import { useState } from "react";
import { AuthDialog } from "@/features/auth/AuthDialog";
import { DashboardPage } from "@/features/dashboard/DashboardPage";
import { LogsPage } from "@/features/logs/LogsPage";
import { ProfilesPage } from "@/features/profiles/ProfilesPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { SubscriptionsPage } from "@/features/subscriptions/SubscriptionsPage";
import type { PageId } from "@/types/navigation";
import { Sidebar } from "./Sidebar";

export function AppShell() {
  const [page, setPage] = useState<PageId>("dashboard");

  return (
    <div className="flex h-full min-h-0 bg-bg text-text">
      <Sidebar page={page} onNavigate={setPage} />
      <main id="main-content" className="scrollbar-thin min-h-0 min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto w-full max-w-[1120px] px-6 py-6 lg:px-8 lg:py-7">
          {page === "dashboard" && <DashboardPage onNavigate={setPage} />}
          {page === "profiles" && <ProfilesPage onNavigate={setPage} />}
          {page === "subscriptions" && <SubscriptionsPage onNavigate={setPage} />}
          {page === "logs" && <LogsPage />}
          {page === "settings" && <SettingsPage onNavigate={setPage} />}
        </div>
      </main>
      <AuthDialog />
    </div>
  );
}
