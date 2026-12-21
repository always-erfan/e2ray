import { useState } from "react";
import { Globe, RefreshCw } from "lucide-react";
import { Alert } from "@/components/ui/Alert";
import { Card } from "@/components/ui/Card";
import { IconButton } from "@/components/ui/IconButton";
import { SectionHeader } from "@/components/ui/SectionHeader";
import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { ConnectionService, ConnectionState } from "@/lib/api";
import { errorMessage, formatDuration } from "@/lib/format";
import { useNow } from "@/hooks/useNow";
import { stateMeta } from "@/lib/labels";
import { SessionDetails } from "./SessionDetails";

export function SessionCard() {
  const { status, settings } = useApp();
  const toast = useToast();
  const now = useNow(1000);
  const [probing, setProbing] = useState(false);
  const meta = stateMeta(status.state);
  const sinceMs = status.since ? Date.parse(status.since) : Number.NaN;
  const uptime = meta.active && Number.isFinite(sinceMs) ? formatDuration((now - sinceMs) / 1000) : "—";
  const killSwitch = status.killSwitch ? "Armed" : settings.killSwitch ? "Standby" : "Off";

  const refreshIp = async () => {
    setProbing(true);
    try {
      await ConnectionService.RefreshIP();
    } catch (err) {
      toast.error(errorMessage(err, "Could not refresh public IP"));
    } finally {
      setProbing(false);
    }
  };

  return (
    <Card className="p-5">
      <SectionHeader
        title="Session details"
        icon={Globe}
        action={
          !meta.active ? (
            <IconButton label="Refresh direct public IP" size="sm" disabled={probing} onClick={() => void refreshIp()}>
              <RefreshCw className={probing ? "size-3.5 animate-spin" : "size-3.5"} aria-hidden="true" />
            </IconButton>
          ) : undefined
        }
      />
      {status.state === ConnectionState.StateReconnecting && (
        <Alert tone="warning" className="mt-3">
          Reconnecting — attempt {status.reconnectAttempt} of {settings.reconnectAttempts}.
        </Alert>
      )}
      <SessionDetails status={status} meta={meta} uptime={uptime} killSwitch={killSwitch} />
    </Card>
  );
}
