import type {
  ConnectionStatus,
  DiagnosticsReport,
  EngineInfo,
  Settings,
  Subscription,
} from "@/lib/api";

export interface AppState {
  ready: boolean;
  loadError: string;
  version: string;
  commit: string;
  settings: Settings;
  status: ConnectionStatus;
  engines: EngineInfo[];
  diagnostics: DiagnosticsReport;
  subscriptions: Subscription[];
  profileCount: number;
  groups: string[];
  vaultMode: string;
  vaultError: string;
  logPath: string;
  dataDir: string;
}
