import { useState } from "react";
import { Alert } from "@/components/ui/Alert";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { PageHeader } from "@/components/ui/PageHeader";
import { useApp } from "@/context/AppContext";
import { useAllProfiles } from "@/hooks/useAllProfiles";
import { AppService } from "@/lib/api";
import { stateMeta } from "@/lib/labels";
import type { PageId } from "@/types/navigation";
import { AboutCard } from "./AboutCard";
import { DiagnosticsPanel } from "./DiagnosticsPanel";
import { SettingsHeaderActions } from "./SettingsHeaderActions";
import { SettingsSections } from "./SettingsSections";
import { useSettingsDraft } from "./useSettingsDraft";

export function SettingsPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const app = useApp();
  const { draft, dirty, saving, error, patch, reset, save } = useSettingsDraft();
  const { profiles } = useAllProfiles();
  const [quitOpen, setQuitOpen] = useState(false);
  const active = stateMeta(app.status.state).active;

  const requestQuit = () => {
    if (active && app.settings.confirmQuitWhileConnected) setQuitOpen(true);
    else void AppService.Quit();
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Settings"
        description="Tune connectivity, privacy and diagnostics. Changes take effect after saving."
        actions={<SettingsHeaderActions dirty={dirty} saving={saving} onReset={reset} onSave={() => void save()} />}
      />
      {error && <Alert tone="danger" title="Settings not saved">{error}</Alert>}
      <SettingsSections draft={draft} profiles={profiles} onChange={patch} />
      <DiagnosticsPanel diagnostics={app.diagnostics} onRefresh={() => void app.refreshDiagnostics()} />
      <AboutCard
        version={app.version}
        commit={app.commit}
        vaultMode={app.vaultMode}
        vaultError={app.vaultError}
        dataDir={app.dataDir}
        logPath={app.logPath}
        onOpenLogs={() => onNavigate("logs")}
        onQuit={requestQuit}
      />
      <ConfirmDialog
        open={quitOpen}
        title="Quit while connected?"
        message="Quitting disconnects the active VPN session and restores the system network configuration."
        confirmLabel="Disconnect & quit"
        onConfirm={() => void AppService.Quit()}
        onClose={() => setQuitOpen(false)}
      />
    </div>
  );
}
