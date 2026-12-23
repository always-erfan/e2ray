import { useEffect, useState } from "react";
import { ProfileService, type CredentialField } from "@/lib/api";
import { initializeCredentialValues } from "@/lib/credentials";
import { errorMessage } from "@/lib/format";

export function useCredentialRequirements(profileId: string) {
  const [fields, setFields] = useState<CredentialField[] | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  const [loadError, setLoadError] = useState("");

  useEffect(() => {
    let cancelled = false;
    ProfileService.CredentialRequirements(profileId)
      .then((requirements) => {
        if (cancelled) return;
        const list = requirements ?? [];
        setFields(list);
        setValues(initializeCredentialValues(list));
      })
      .catch((err) => {
        if (!cancelled) setLoadError(errorMessage(err, "Could not load credential requirements"));
      });
    return () => {
      cancelled = true;
    };
  }, [profileId]);

  return { fields, values, setValues, loadError };
}
