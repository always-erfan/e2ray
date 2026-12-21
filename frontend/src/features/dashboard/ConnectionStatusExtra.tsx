import { Alert } from "@/components/ui/Alert";
import { Badge } from "@/components/ui/Badge";
import type { ConnectionStatus } from "@/lib/api";
import type { StateMeta } from "@/lib/labels";

interface ConnectionStatusExtraProps {
  status: ConnectionStatus;
  meta: StateMeta;
}

export function ConnectionStatusExtra({ status, meta }: ConnectionStatusExtraProps) {
  return (
    <>
      {status.error && (
        <Alert tone="danger" title={meta.tone === "danger" ? "Connection failed" : "Connection error"}>
          {status.error}
        </Alert>
      )}
      {status.warning && <Alert tone="warning">{status.warning}</Alert>}
      {meta.active && (
        <div className="flex flex-wrap items-center gap-2">
          {status.verified ? (
            <Badge tone="success" dot>Verified tunnel</Badge>
          ) : (
            <Badge tone="warning" dot>Verification pending</Badge>
          )}
          {status.killSwitch && <Badge tone="success">Kill switch armed</Badge>}
          {status.publicIp && (
            <Badge tone="primary">
              <span className="font-mono">{status.publicIp}</span>
            </Badge>
          )}
        </div>
      )}
    </>
  );
}
