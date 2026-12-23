import type { Profile } from "@/lib/api";
import { ProfileEditForm } from "./ProfileEditForm";

interface ProfileEditDialogProps {
  profile: Profile | null;
  onClose: () => void;
}

export function ProfileEditDialog({ profile, onClose }: ProfileEditDialogProps) {
  if (!profile) return null;
  return <ProfileEditForm key={profile.id} profile={profile} onClose={onClose} />;
}
