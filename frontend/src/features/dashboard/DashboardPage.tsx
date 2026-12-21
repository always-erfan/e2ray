import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { useApp } from "@/context/AppContext";
import { useAllProfiles } from "@/hooks/useAllProfiles";
import type { PageId } from "@/types/navigation";
import { ConnectionHero } from "./ConnectionHero";
import { HistoryCard } from "./HistoryCard";
import { SessionCard } from "./SessionCard";
import { StatsGrid } from "./StatsGrid";
import { useSelectedProfile } from "./useSelectedProfile";

export function DashboardPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const { settings } = useApp();
  const { profiles, loading, reload } = useAllProfiles();
  const { selectedId, select } = useSelectedProfile(profiles, settings.autoConnectProfileId ?? "");

  return (
    <div className="space-y-5">
      <PageHeader
        title="Dashboard"
        description="Control your encrypted tunnel and watch live telemetry from the active session."
        actions={
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            icon={<RefreshCw className="size-3.5" aria-hidden="true" />}
            onClick={() => void reload()}
          >
            Refresh
          </Button>
        }
      />
      <ConnectionHero
        profiles={profiles}
        loading={loading}
        selectedId={selectedId}
        onSelect={select}
        onManageProfiles={() => onNavigate("profiles")}
      />
      <StatsGrid />
      <div className="grid gap-5 lg:grid-cols-[1.05fr_1fr]">
        <SessionCard />
        <HistoryCard />
      </div>
    </div>
  );
}
