import { ConnectionState, ConnectionStatus, DiagnosticsReport, Settings, type Subscription } from "@/lib/api";
import type { AppState } from "@/types/app";

export function createDefaultStatus(): ConnectionStatus {
  return new ConnectionStatus({ state: ConnectionState.StateDisconnected });
}

export function createDefaultSettings(): Settings {
  return new Settings({
    theme: "system",
    language: "en",
    autoReconnect: true,
    reconnectAttempts: 5,
    connectionTimeoutSeconds: 45,
    dnsLeakProtection: true,
    ipv6LeakProtection: true,
    allowLan: true,
    subscriptionAutoUpdate: true,
    subscriptionUpdateHours: 12,
    logLevel: "info",
    confirmQuitWhileConnected: true,
  });
}

export function createDefaultDiagnostics(): DiagnosticsReport {
  return new DiagnosticsReport();
}

export const EMPTY_APP_STATE: AppState = {
  ready: false,
  loadError: "",
  version: "",
  commit: "",
  settings: createDefaultSettings(),
  status: createDefaultStatus(),
  engines: [],
  diagnostics: createDefaultDiagnostics(),
  subscriptions: [] as Subscription[],
  profileCount: 0,
  groups: [],
  vaultMode: "",
  vaultError: "",
  logPath: "",
  dataDir: "",
};
