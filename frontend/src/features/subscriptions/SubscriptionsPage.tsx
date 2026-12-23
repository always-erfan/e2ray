import { useState } from "react";
import { Plus } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { PageHeader } from "@/components/ui/PageHeader";
import { useApp } from "@/context/AppContext";
import type { Subscription } from "@/lib/api";
import type { PageId } from "@/types/navigation";
import { AddSubscriptionDialog } from "./AddSubscriptionDialog";
import { EditSubscriptionDialog } from "./EditSubscriptionDialog";
import { SubscriptionGrid } from "./SubscriptionGrid";
import { useSubscriptionActions } from "./useSubscriptionActions";

export function SubscriptionsPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const { subscriptions } = useApp();
  const actions = useSubscriptionActions();
  const [addOpen, setAddOpen] = useState(false);
  const [editing, setEditing] = useState<Subscription | null>(null);
  const deleting = actions.deleting;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Subscriptions"
        description="Remote profile feeds refresh on your schedule and keep profiles available offline."
        actions={
          <Button variant="primary" size="sm" icon={<Plus className="size-4" aria-hidden="true" />} onClick={() => setAddOpen(true)}>
            Add subscription
          </Button>
        }
      />
      <SubscriptionGrid
        subscriptions={subscriptions}
        busyId={actions.busyId}
        onUpdate={(subscription) => void actions.update(subscription)}
        onToggle={(subscription, enabled) => void actions.setEnabled(subscription, enabled)}
        onEdit={setEditing}
        onDelete={actions.setDeleting}
        onViewProfiles={() => onNavigate("profiles")}
        onAdd={() => setAddOpen(true)}
      />
      {addOpen && <AddSubscriptionDialog onClose={() => setAddOpen(false)} />}
      {editing && <EditSubscriptionDialog subscription={editing} onClose={() => setEditing(null)} />}
      <ConfirmDialog
        open={deleting !== null}
        title="Delete subscription?"
        message={deleting ? `“${deleting.name}” and its ${deleting.profileCount} downloaded profile${deleting.profileCount === 1 ? "" : "s"} will be removed.` : ""}
        confirmLabel="Delete subscription"
        busy={actions.deleteBusy}
        onConfirm={() => void actions.remove()}
        onClose={() => { if (!actions.deleteBusy) actions.setDeleting(null); }}
      />
    </div>
  );
}
