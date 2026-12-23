import { useState } from "react";
import { ProfileService } from "@/lib/api";
import { splitTags } from "@/lib/collections";
import { errorMessage } from "@/lib/format";
import type { Profile } from "@/lib/api";
import { useToast } from "@/context/ToastContext";

export function useProfileEditForm(profile: Profile, onClose: () => void) {
  const toast = useToast();
  const [name, setName] = useState(profile.name);
  const [description, setDescription] = useState(profile.description ?? "");
  const [group, setGroup] = useState(profile.group ?? "");
  const [tags, setTags] = useState((profile.tags ?? []).join(", "));
  const [favorite, setFavorite] = useState(profile.favorite);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const save = async () => {
    if (!name.trim()) {
      setError("Profile name cannot be empty.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await ProfileService.UpdateProfile(profile.id, name.trim(), description.trim(), group.trim(), favorite, splitTags(tags));
      toast.success("Profile updated");
      onClose();
    } catch (err) {
      const message = errorMessage(err, "Could not update profile");
      setError(message);
      toast.error(message);
    } finally {
      setBusy(false);
    }
  };

  return {
    name, setName, description, setDescription, group, setGroup,
    tags, setTags, favorite, setFavorite, busy, error, save,
  };
}
