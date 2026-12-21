import { useCallback, useEffect, useState } from "react";
import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { Settings } from "@/lib/api";
import { errorMessage } from "@/lib/format";

export function useSettingsDraft() {
  const { settings, updateSettings } = useApp();
  const toast = useToast();
  const [draft, setDraft] = useState<Settings>(() => new Settings({ ...settings }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setDraft(new Settings({ ...settings }));
    setError("");
  }, [settings]);

  const dirty = JSON.stringify(draft) !== JSON.stringify(settings);

  const patch = useCallback((values: Partial<Settings>) => {
    setDraft((prev) => new Settings({ ...prev, ...values }));
    setError("");
  }, []);

  const reset = useCallback(() => {
    setDraft(new Settings({ ...settings }));
    setError("");
  }, [settings]);

  const save = async () => {
    setSaving(true);
    setError("");
    try {
      const problem = await updateSettings(draft);
      if (problem) {
        setError(problem);
      } else {
        toast.success("Settings saved");
      }
    } catch (err) {
      setError(errorMessage(err, "Settings could not be saved"));
    } finally {
      setSaving(false);
    }
  };

  return { draft, dirty, saving, error, patch, reset, save };
}
