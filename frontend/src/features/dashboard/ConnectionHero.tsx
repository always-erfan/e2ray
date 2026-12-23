import { useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { useToast } from "@/context/ToastContext";
import { useApp } from "@/context/AppContext";
import { ConnectionService, type Profile } from "@/lib/api";
import { errorMessage } from "@/lib/format";
import { stateMeta } from "@/lib/labels";
import { ConnectButton } from "./ConnectButton";
import { ConnectionSummary } from "./ConnectionSummary";

interface ConnectionHeroProps {
  profiles: Profile[];
  loading: boolean;
  selectedId: string;
  onSelect: (id: string) => void;
  onManageProfiles: () => void;
}

export function ConnectionHero({ profiles, loading, selectedId, onSelect, onManageProfiles }: ConnectionHeroProps) {
  const { status } = useApp();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const meta = stateMeta(status.state);
  const canConnect = meta.active || selectedId !== "";

  const toggle = async () => {
    setBusy(true);
    try {
      if (meta.active) await ConnectionService.Disconnect();
      else await ConnectionService.Connect(selectedId);
    } catch (err) {
      toast.error(errorMessage(err, meta.active ? "Could not disconnect" : "Could not connect"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="relative overflow-hidden">
      <div aria-hidden="true" className="pointer-events-none absolute -right-24 -top-28 size-72 rounded-full bg-primary-soft blur-3xl" />
      <div className="relative grid items-center gap-6 p-6 sm:grid-cols-[auto_1fr]">
        <div className="flex flex-col items-center gap-3">
          <ConnectButton meta={meta} busy={busy} disabled={!canConnect} onClick={() => void toggle()} />
          <Badge tone={meta.tone} dot>
            {meta.label}
          </Badge>
        </div>
        <ConnectionSummary
          profiles={profiles}
          loading={loading}
          selectedId={selectedId}
          onSelect={onSelect}
          onManageProfiles={onManageProfiles}
        />
      </div>
    </Card>
  );
}
