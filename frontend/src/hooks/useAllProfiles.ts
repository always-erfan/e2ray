import { useCallback, useEffect, useState } from "react";
import { ProfileService, type Profile } from "@/lib/api";
import { compact } from "@/lib/collections";
import { useWailsEvent } from "./useWailsEvent";

/** Loads every stored profile and reloads when the backend reports changes. */
export function useAllProfiles() {
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [loading, setLoading] = useState(true);

  const reload = useCallback(async () => {
    try {
      const list = await ProfileService.ListProfiles({
        Query: "",
        Group: "",
        SubscriptionID: "",
        FavoritesOnly: false,
        Engine: "",
        Sort: "",
        Limit: 0,
      });
      setProfiles(compact(list));
    } catch {
      setProfiles([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);
  useWailsEvent<number>("profiles:changed", () => void reload());

  return { profiles, loading, reload };
}
