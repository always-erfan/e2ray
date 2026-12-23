import { useCallback, useEffect, useRef, useState } from "react";
import { AppService, ConnectionStatus, Settings } from "@/lib/api";
import { mapBootstrap } from "@/lib/bootstrap";
import { compact } from "@/lib/collections";
import { EMPTY_APP_STATE } from "@/lib/defaults";
import { errorMessage } from "@/lib/format";
import type { AppState } from "@/types/app";
import { useToast } from "@/context/ToastContext";
import { useWailsEvent } from "./useWailsEvent";
export interface AppStore extends AppState {
  updateSettings: (patch: Partial<Settings>) => Promise<string>;
  refreshBootstrap: () => Promise<void>;
  refreshDiagnostics: () => Promise<void>;
}

export function useAppStore(): AppStore {
  const [state, setState] = useState<AppState>(EMPTY_APP_STATE);
  const toast = useToast();
  const refreshTimer = useRef<number | null>(null);
  const refreshBootstrap = useCallback(async () => {
    try {
      const boot = await AppService.GetBootstrap();
      setState((prev) => ({ ...prev, ...mapBootstrap(boot) }));
    } catch (err) {
      const message = errorMessage(err, "Could not refresh application state");
      setState((prev) => (prev.ready ? prev : { ...prev, loadError: message }));
      toast.error(message);
    }
  }, [toast]);

  const scheduleRefresh = useCallback(() => {
    if (refreshTimer.current !== null) window.clearTimeout(refreshTimer.current);
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = null;
      void refreshBootstrap();
    }, 200);
  }, [refreshBootstrap]);
  useEffect(() => {
    void refreshBootstrap();
    return () => {
      if (refreshTimer.current !== null) window.clearTimeout(refreshTimer.current);
    };
  }, [refreshBootstrap]);
  useWailsEvent<ConnectionStatus>("connection:status", (data) => {
    setState((prev) => ({ ...prev, status: ConnectionStatus.createFrom(data) }));
  });
  useWailsEvent<number>("profiles:changed", scheduleRefresh);
  useWailsEvent<number>("subscriptions:changed", scheduleRefresh);

  const updateSettings = useCallback(async (patch: Partial<Settings>): Promise<string> => {
    try {
      const saved = await AppService.SaveSettings(new Settings({ ...state.settings, ...patch }));
      setState((prev) => ({ ...prev, settings: new Settings(saved) }));
      return "";
    } catch (err) {
      const message = errorMessage(err, "Could not save settings");
      toast.error(message);
      return message;
    }
  }, [state.settings, toast]);
  const refreshDiagnostics = useCallback(async () => {
    try {
      const diagnostics = await AppService.GetDiagnostics();
      setState((prev) => ({ ...prev, diagnostics, engines: compact(diagnostics.engines) }));
    } catch (err) {
      toast.error(errorMessage(err, "Could not refresh diagnostics"));
    }
  }, [toast]);
  return { ...state, updateSettings, refreshBootstrap, refreshDiagnostics };
}
