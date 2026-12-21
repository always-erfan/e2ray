import { useState } from "react";
import { useToast } from "@/context/ToastContext";
import { SubscriptionService, type Subscription } from "@/lib/api";
import { errorMessage } from "@/lib/format";

export function useEditSubscription(subscription: Subscription, onClose: () => void) {
  const toast = useToast();
  const [name, setName] = useState(subscription.name);
  const [autoUpdate, setAutoUpdate] = useState(subscription.autoUpdate);
  const [intervalMinutes, setIntervalMinutes] = useState(
    subscription.updateIntervalMinutes >= 15 ? subscription.updateIntervalMinutes : 720,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async () => {
    if (!name.trim()) {
      setError("Subscription name cannot be empty.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await SubscriptionService.UpdateSettings(subscription.id, name.trim(), autoUpdate, intervalMinutes);
      toast.success("Subscription settings saved");
      onClose();
    } catch (err) {
      setError(errorMessage(err, "Could not save subscription settings"));
    } finally {
      setBusy(false);
    }
  };

  return { name, setName, autoUpdate, setAutoUpdate, intervalMinutes, setIntervalMinutes, busy, error, submit };
}
