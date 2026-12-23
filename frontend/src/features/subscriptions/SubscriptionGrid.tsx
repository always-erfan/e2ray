import { Plus, Rss } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import type { Subscription } from "@/lib/api";
import { SubscriptionCard } from "./SubscriptionCard";

interface SubscriptionGridProps {
  subscriptions: Subscription[];
  busyId: string;
  onUpdate: (subscription: Subscription) => void;
  onToggle: (subscription: Subscription, enabled: boolean) => void;
  onEdit: (subscription: Subscription) => void;
  onDelete: (subscription: Subscription) => void;
  onViewProfiles: () => void;
  onAdd: () => void;
}

export function SubscriptionGrid(props: SubscriptionGridProps) {
  const { subscriptions } = props;
  if (subscriptions.length === 0) {
    return (
      <div className="rounded-xl border border-border bg-surface">
        <EmptyState
          icon={Rss}
          title="No subscriptions yet"
          description="Add a subscription URL to download its profiles and keep them up to date automatically."
          action={
            <Button variant="primary" icon={<Plus className="size-4" aria-hidden="true" />} onClick={props.onAdd}>
              Add subscription
            </Button>
          }
        />
      </div>
    );
  }

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      {subscriptions.map((subscription) => (
        <SubscriptionCard
          key={subscription.id}
          subscription={subscription}
          busy={props.busyId === subscription.id}
          onUpdate={() => props.onUpdate(subscription)}
          onToggle={(enabled) => props.onToggle(subscription, enabled)}
          onEdit={() => props.onEdit(subscription)}
          onDelete={() => props.onDelete(subscription)}
          onViewProfiles={props.onViewProfiles}
        />
      ))}
    </div>
  );
}
