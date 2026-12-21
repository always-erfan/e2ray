import { ConnectionStatus, Settings, type Bootstrap } from "@/lib/api";
import { compact } from "@/lib/collections";
import type { AppState } from "@/types/app";

export function mapBootstrap(boot: Bootstrap): AppState {
  return {
    ready: true,
    loadError: "",
    version: boot.version,
    commit: boot.commit,
    settings: new Settings(boot.settings),
    status: ConnectionStatus.createFrom(boot.status),
    engines: compact(boot.engines),
    diagnostics: boot.diagnostics,
    subscriptions: compact(boot.subscriptions),
    profileCount: boot.profileCount,
    groups: boot.groups ?? [],
    vaultMode: boot.vaultMode,
    vaultError: boot.vaultError ?? "",
    logPath: boot.logPath,
    dataDir: boot.dataDir,
  };
}
