import { useState } from "react";
import { useToast } from "@/context/ToastContext";
import { SubscriptionService } from "@/lib/api";
import { errorMessage } from "@/lib/format";

export function useAddSubscription(onClose: () => void) {
  const toast = useToast();
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async () => {
    if (!url.trim()) {
      setError("Subscription URL is required.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const subscription = await SubscriptionService.Add(name.trim(), url.trim());
      const count = subscription?.profileCount ?? 0;
      toast.success(`Subscription added with ${count} profile${count === 1 ? "" : "s"}`);
      onClose();
    } catch (err) {
      setError(errorMessage(err, "Could not add subscription"));
    } finally {
      setBusy(false);
    }
  };

  return { name, setName, url, setUrl, busy, error, submit };
}
