import { useState } from "react";
import { useToast } from "@/context/ToastContext";
import { ProfileService, type Profile } from "@/lib/api";
import { validateRequiredFields } from "@/lib/credentials";
import { errorMessage } from "@/lib/format";
import { useCredentialRequirements } from "./useCredentialRequirements";

export function useCredentialsForm(profile: Profile, onClose: () => void) {
  const toast = useToast();
  const { fields, values, setValues, loadError } = useCredentialRequirements(profile.id);
  const [remember, setRemember] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirmRemove, setConfirmRemove] = useState(false);

  const save = async () => {
    const problem = validateRequiredFields(fields ?? [], values);
    if (problem) return setError(problem);
    setBusy(true);
    setError("");
    try {
      await ProfileService.SaveCredentials(profile.id, values, remember);
      toast.success("Credentials saved");
      onClose();
    } catch (err) {
      const message = errorMessage(err, "Could not save credentials");
      setError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    try {
      await ProfileService.RemoveCredentials(profile.id);
      toast.success("Saved credentials removed");
      onClose();
    } catch (err) {
      toast.error(errorMessage(err, "Could not remove credentials"));
    } finally {
      setBusy(false);
    }
  };

  const setValue = (key: string, value: string) => setValues((prev) => ({ ...prev, [key]: value }));
  return {
    fields, loadError, values, setValue, remember, setRemember, busy, error, confirmRemove,
    setConfirmRemove, save, remove, hasFields: (fields ?? []).length > 0,
  };
}

export type CredentialsFormState = ReturnType<typeof useCredentialsForm>;
