import type { Subscription } from "@/lib/api";
import { formatDateTime, formatMinutes, formatRelative } from "@/lib/format";

export function SubscriptionDetails({ subscription }: { subscription: Subscription }) {
  return (
    <dl className="grid grid-cols-3 gap-3 rounded-lg bg-surface-2 p-3 text-xs">
      <div>
        <dt className="text-faint">Profiles</dt>
        <dd className="mt-0.5 font-semibold tabular-nums text-text">{subscription.profileCount}</dd>
      </div>
      <div>
        <dt className="text-faint">Last updated</dt>
        <dd className="mt-0.5 font-medium text-text" title={formatDateTime(subscription.lastUpdated)}>
          {formatRelative(subscription.lastUpdated)}
        </dd>
      </div>
      <div>
        <dt className="text-faint">Schedule</dt>
        <dd className="mt-0.5 font-medium text-text">
          {subscription.autoUpdate ? `Every ${formatMinutes(subscription.updateIntervalMinutes)}` : "Manual"}
        </dd>
      </div>
    </dl>
  );
}
