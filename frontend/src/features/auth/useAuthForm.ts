import { useCallback, useState } from "react";
import { ConnectionService, type AuthChallenge } from "@/lib/api";
import { useToast } from "@/context/ToastContext";
import { initializeCredentialValues, validateRequiredFields } from "@/lib/credentials";
import { errorMessage } from "@/lib/format";

export function useAuthForm(challenge: AuthChallenge) {
  const toast = useToast();
  const [values, setValues] = useState<Record<string, string>>(() => initializeCredentialValues(challenge.fields ?? []));
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const setValue = useCallback((key: string, value: string) => {
    setValues((prev) => ({ ...prev, [key]: value }));
  }, []);

  const submit = useCallback(async () => {
    const validation = validateRequiredFields(challenge.fields ?? [], values);
    if (validation) {
      setError(validation);
      return;
    }
    setBusy(true);
    setError("");
    try {
      await ConnectionService.SubmitAuth({ challengeId: challenge.id, values, remember });
      toast.success("Authentication submitted");
    } catch (err) {
      const message = errorMessage(err, "Authentication failed");
      setError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  }, [challenge, values, remember, toast]);

  const cancel = useCallback(async () => {
    setBusy(true);
    try {
      await ConnectionService.CancelAuth(challenge.id);
    } catch (err) {
      toast.error(errorMessage(err, "Could not cancel authentication"));
    } finally {
      setBusy(false);
    }
  }, [challenge.id, toast]);

  return { values, setValue, remember, setRemember, busy, error, submit, cancel };
}
