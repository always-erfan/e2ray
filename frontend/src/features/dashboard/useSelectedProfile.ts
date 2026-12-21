import { useCallback, useEffect, useState } from "react";
import type { Profile } from "@/lib/api";
import { readLocal, writeLocal } from "@/lib/localStore";

const STORAGE_KEY = "e2ray.selectedProfile";

export function useSelectedProfile(profiles: Profile[], autoConnectId: string) {
  const [selectedId, setSelectedId] = useState<string>(() => readLocal(STORAGE_KEY));

  useEffect(() => {
    if (profiles.length === 0) return;
    if (selectedId && profiles.some((profile) => profile.id === selectedId)) return;
    const preferred =
      (autoConnectId && profiles.find((profile) => profile.id === autoConnectId)?.id) ||
      profiles.find((profile) => profile.favorite)?.id ||
      profiles[0].id;
    setSelectedId(preferred);
    writeLocal(STORAGE_KEY, preferred);
  }, [profiles, selectedId, autoConnectId]);

  const select = useCallback((id: string) => {
    setSelectedId(id);
    if (id) writeLocal(STORAGE_KEY, id);
  }, []);

  const selected = profiles.find((profile) => profile.id === selectedId) ?? null;
  return { selectedId, selected, select };
}
