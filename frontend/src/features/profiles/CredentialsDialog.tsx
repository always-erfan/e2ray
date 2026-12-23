import type { Profile } from "@/lib/api";
import { CredentialsForm } from "./CredentialsForm";

interface CredentialsDialogProps {
  profile: Profile | null;
  onClose: () => void;
}

export function CredentialsDialog({ profile, onClose }: CredentialsDialogProps) {
  if (!profile) return null;
  return <CredentialsForm key={profile.id} profile={profile} onClose={onClose} />;
}
