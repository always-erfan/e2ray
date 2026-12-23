import { useState } from "react";
import { useToast } from "@/context/ToastContext";
import { SubscriptionService, type Subscription } from "@/lib/api";
import { errorMessage } from "@/lib/format";

export function useSubscriptionActions() {
  const toast = useToast();
  const [busyId, setBusyId] = useState("");
  const [deleting, setDeleting] = useState<Subscription | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);

  const update = async (subscription: Subscription) => {
    setBusyId(subscription.id);
    try {
      await SubscriptionService.Update(subscription.id);
      toast.success(`Updated ${subscription.name}`);
    } catch (err) {
      toast.error(errorMessage(err, "Subscription update failed"));
    } finally {
      setBusyId("");
    }
  };

  const setEnabled = async (subscription: Subscription, enabled: boolean) => {
    setBusyId(subscription.id);
    try {
      await SubscriptionService.SetEnabled(subscription.id, enabled);
    } catch (err) {
      toast.error(errorMessage(err, "Could not update subscription"));
    } finally {
      setBusyId("");
    }
  };

  const remove = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      await SubscriptionService.Delete(deleting.id);
      toast.success("Subscription deleted");
      setDeleting(null);
    } catch (err) {
      toast.error(errorMessage(err, "Could not delete subscription"));
    } finally {
      setDeleteBusy(false);
    }
  };

  return { busyId, deleting, setDeleting, deleteBusy, update, setEnabled, remove };
}
