import { useEffect } from "react";
import { useApp } from "@/context/AppContext";
import { BootScreen } from "@/components/layout/BootScreen";
import { AppShell } from "@/components/layout/AppShell";
import { ToastProvider } from "@/context/ToastContext";
import { useResolvedTheme } from "@/hooks/useResolvedTheme";
import { AppProvider } from "@/context/AppContext";

function ThemeSync() {
  const { settings } = useApp();
  const theme = useResolvedTheme(settings.theme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  return null;
}

function AppGate() {
  const { ready, loadError, refreshBootstrap } = useApp();

  if (!ready || loadError) {
    return <BootScreen error={loadError || undefined} onRetry={() => void refreshBootstrap()} />;
  }

  return (
    <>
      <ThemeSync />
      <AppShell />
    </>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <AppProvider>
        <AppGate />
      </AppProvider>
    </ToastProvider>
  );
}
