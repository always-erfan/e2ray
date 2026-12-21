import { useCallback, useState } from "react";
import { useApp } from "@/context/AppContext";
import { useToast } from "@/context/ToastContext";
import { ConnectionService, ProfileService, type Profile } from "@/lib/api";
import { errorMessage } from "@/lib/format";
import { stateMeta } from "@/lib/labels";
import type { PageId } from "@/types/navigation";

export function useProfileActions(onNavigate: (page: PageId) => void) {
  const toast = useToast();
  const { status } = useApp();
  const [busyId, setBusyId] = useState("");
  const [deleting, setDeleting] = useState<Profile | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const active = stateMeta(status.state).active;
  const connectedId = active ? status.profileId ?? "" : "";

  const run = useCallback(async (profile: Profile, action: () => Promise<unknown>, failure: string) => {
    setBusyId(profile.id);
    try {
      await action();
    } catch (err) {
      toast.error(errorMessage(err, failure));
    } finally {
      setBusyId("");
    }
  }, [toast]);

  const toggleFavorite = (profile: Profile) => run(profile, () => ProfileService.ToggleFavorite(profile.id), "Could not update favorite");
  const duplicate = (profile: Profile) => run(profile, async () => {
    await ProfileService.DuplicateProfile(profile.id);
    toast.success("Profile duplicated");
  }, "Could not duplicate profile");

  const connect = async (profile: Profile) => {
    try {
      if (profile.id === connectedId) await ConnectionService.Disconnect();
      else {
        await ConnectionService.Connect(profile.id);
        onNavigate("dashboard");
      }
    } catch (err) {
      toast.error(errorMessage(err, "Could not change connection"));
    }
  };

  const remove = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    try {
      await ProfileService.DeleteProfile(deleting.id);
      toast.success("Profile deleted");
      setDeleting(null);
    } catch (err) {
      toast.error(errorMessage(err, "Could not delete profile"));
    } finally {
      setDeleteBusy(false);
    }
  };

  return { busyId, deleting, setDeleting, deleteBusy, active, connectedId, toggleFavorite, duplicate, connect, remove };
}
