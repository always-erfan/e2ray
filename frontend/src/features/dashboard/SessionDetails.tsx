import { Badge } from "@/components/ui/Badge";
import { DetailRow } from "@/components/ui/DetailRow";
import type { ConnectionStatus } from "@/lib/api";
import { engineLabel, type StateMeta } from "@/lib/labels";

interface SessionDetailsProps {
  status: ConnectionStatus;
  meta: StateMeta;
  uptime: string;
  killSwitch: string;
}

export function SessionDetails({ status, meta, uptime, killSwitch }: SessionDetailsProps) {
  return (
    <dl className="mt-3">
      <DetailRow label="Server">{status.server || "—"}</DetailRow>
      <DetailRow label="Engine">{engineLabel(status.engine)}</DetailRow>
      <DetailRow label="Interface" mono>{status.interface || "—"}</DetailRow>
      <DetailRow label="Uptime">{uptime}</DetailRow>
      <DetailRow label="Tunnel public IP" mono>{status.publicIp || "—"}</DetailRow>
      <DetailRow label={meta.active ? "Direct IP (pre-tunnel)" : "Direct public IP"} mono>
        {status.directIp || "—"}
      </DetailRow>
      <DetailRow label="Kill switch">
        <Badge tone={status.killSwitch ? "success" : "neutral"}>{killSwitch}</Badge>
      </DetailRow>
      <DetailRow label="Tunnel verification">
        {meta.active ? (
          <Badge tone={status.verified ? "success" : "warning"}>{status.verified ? "Verified" : "Pending"}</Badge>
        ) : (
          "—"
        )}
      </DetailRow>
    </dl>
  );
}
