import { useCallback, useEffect, useState } from "react";
import { ProfileService, type Profile } from "@/lib/api";
import { compact } from "@/lib/collections";
import { useWailsEvent } from "./useWailsEvent";

export interface ProfileQuery {
  query: string;
  group: string;
  engine: string;
  favoritesOnly: boolean;
  sort: string;
}

/** Loads profiles matching the active filter, with live refresh. */
export function useProfileList(filter: ProfileQuery) {
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [loading, setLoading] = useState(true);
  const { query, group, engine, favoritesOnly, sort } = filter;

  const reload = useCallback(async () => {
    try {
      const list = await ProfileService.ListProfiles({
        Query: query,
        Group: group,
        SubscriptionID: "",
        FavoritesOnly: favoritesOnly,
        Engine: engine,
        Sort: sort,
        Limit: 0,
      });
      setProfiles(compact(list));
    } catch {
      setProfiles([]);
    } finally {
      setLoading(false);
    }
  }, [query, group, engine, favoritesOnly, sort]);

  useEffect(() => {
    void reload();
  }, [reload]);
  useWailsEvent<number>("profiles:changed", () => void reload());

  return { profiles, loading, reload };
}
