import { FileText, Info, LogOut } from "lucide-react";
import { Alert } from "@/components/ui/Alert";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { DetailRow } from "@/components/ui/DetailRow";
import { SectionHeader } from "@/components/ui/SectionHeader";
import { vaultLabel } from "@/lib/labels";
import { PathRow } from "./PathRow";

interface AboutCardProps {
  version: string;
  commit: string;
  vaultMode: string;
  vaultError: string;
  dataDir: string;
  logPath: string;
  onOpenLogs: () => void;
  onQuit: () => void;
}

function vaultTone(mode: string): "success" | "warning" | "neutral" {
  if (mode === "system-keyring") return "success";
  if (mode === "encrypted-file") return "warning";
  return "neutral";
}

export function AboutCard(props: AboutCardProps) {
  return (
    <Card className="p-5">
      <div className="mb-4 flex justify-center rounded-xl bg-white p-3 ring-1 ring-border">
        <img src="/logo.png" alt="e2ray logo" className="size-16 object-contain" />
      </div>
      <SectionHeader title="About & storage" description="Build details and where local data is kept." icon={Info} />
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <dl>
          <DetailRow label="Version">{props.version || "—"}</DetailRow>
          <DetailRow label="Commit" mono>
            {props.commit ? props.commit.slice(0, 12) : "—"}
          </DetailRow>
          <DetailRow label="Credential vault">
            <Badge tone={vaultTone(props.vaultMode)}>{vaultLabel(props.vaultMode)}</Badge>
          </DetailRow>
        </dl>
        <div className="space-y-2.5">
          <PathRow label="Data directory" value={props.dataDir} copyLabel="Data directory path copied" />
          <PathRow label="Log file" value={props.logPath} copyLabel="Log file path copied" />
        </div>
      </div>
      {props.vaultError && (
        <Alert tone="warning" title="Credential vault warning" className="mt-3">
          {props.vaultError}
        </Alert>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" icon={<FileText className="size-3.5" aria-hidden="true" />} onClick={props.onOpenLogs}>
          View logs
        </Button>
        <Button variant="danger" size="sm" icon={<LogOut className="size-3.5" aria-hidden="true" />} onClick={props.onQuit}>
          Quit e2ray
        </Button>
      </div>
    </Card>
  );
}
