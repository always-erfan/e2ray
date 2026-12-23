import { Pencil, RefreshCw, Trash2 } from "lucide-react";
import { Alert } from "@/components/ui/Alert";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { IconButton } from "@/components/ui/IconButton";
import { Switch } from "@/components/ui/Switch";
import type { Subscription } from "@/lib/api";
import { formatLabel } from "@/lib/labels";
import { maskUrl } from "@/lib/format";
import { SubscriptionDetails } from "./SubscriptionDetails";

interface SubscriptionCardProps {
  subscription: Subscription;
  busy: boolean;
  onUpdate: () => void;
  onToggle: (enabled: boolean) => void;
  onEdit: () => void;
  onDelete: () => void;
  onViewProfiles: () => void;
}

export function SubscriptionCard(props: SubscriptionCardProps) {
  const { subscription, busy, onUpdate, onToggle, onEdit, onDelete, onViewProfiles } = props;

  return (
    <Card className="flex flex-col gap-4 p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="truncate text-sm font-semibold text-text">{subscription.name}</h3>
            <Badge tone={subscription.enabled ? "success" : "neutral"} dot>
              {subscription.enabled ? "Enabled" : "Disabled"}
            </Badge>
            {subscription.format && <Badge tone="primary">{formatLabel(subscription.format)}</Badge>}
          </div>
          <p className="mt-1 truncate font-mono text-[11px] text-faint" title={maskUrl(subscription.url)}>
            {maskUrl(subscription.url)}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Switch checked={subscription.enabled} onChange={onToggle} disabled={busy}
            label={subscription.enabled ? "Disable subscription" : "Enable subscription"} />
          <IconButton label="Edit subscription" size="sm" onClick={onEdit}>
            <Pencil className="size-3.5" aria-hidden="true" />
          </IconButton>
          <IconButton label="Delete subscription" size="sm" onClick={onDelete} disabled={busy} className="hover:text-danger">
            <Trash2 className="size-3.5" aria-hidden="true" />
          </IconButton>
        </div>
      </div>
      {subscription.lastError && (
        <Alert tone="warning" title="Last update failed">{subscription.lastError}</Alert>
      )}
      <SubscriptionDetails subscription={subscription} />
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="secondary" size="sm" loading={busy} onClick={onUpdate}
          icon={<RefreshCw className="size-3.5" aria-hidden="true" />}>Update now</Button>
        <Button variant="ghost" size="sm" onClick={onViewProfiles}>View profiles</Button>
      </div>
    </Card>
  );
}
