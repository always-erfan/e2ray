import { Copy, KeyRound, Pencil, Play, Square, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { IconButton } from "@/components/ui/IconButton";
import type { Profile } from "@/lib/api";

export interface ProfileRowActions {
  toggleFavorite: (profile: Profile) => void;
  duplicate: (profile: Profile) => void;
  connect: (profile: Profile) => void;
  edit: (profile: Profile) => void;
  credentials: (profile: Profile) => void;
  remove: (profile: Profile) => void;
}

export interface ProfileActionProps {
  profile: Profile;
  busy: boolean;
  actions: ProfileRowActions;
}

interface ProfileRowActionButtonsProps extends ProfileActionProps {
  connected: boolean;
  blocked: boolean;
}

export function ProfileRowActionButtons(props: ProfileRowActionButtonsProps) {
  const { profile, busy, connected, blocked, actions } = props;
  return (
    <div className="flex shrink-0 items-center gap-1">
      <Button
        variant={connected ? "secondary" : "primary"}
        size="sm"
        loading={busy}
        disabled={blocked}
        onClick={() => actions.connect(profile)}
        icon={connected ? <Square className="size-3.5" aria-hidden="true" /> : <Play className="size-3.5" aria-hidden="true" />}
      >
        {connected ? "Disconnect" : "Connect"}
      </Button>
      <IconButton label="Edit profile" size="sm" onClick={() => actions.edit(profile)}>
        <Pencil className="size-3.5" aria-hidden="true" />
      </IconButton>
      <IconButton label="Profile credentials" size="sm" onClick={() => actions.credentials(profile)}>
        <KeyRound className="size-3.5" aria-hidden="true" />
      </IconButton>
      <IconButton label="Duplicate profile" size="sm" disabled={busy} onClick={() => actions.duplicate(profile)}>
        <Copy className="size-3.5" aria-hidden="true" />
      </IconButton>
      <IconButton label="Delete profile" size="sm" disabled={busy} onClick={() => actions.remove(profile)} className="hover:text-danger">
        <Trash2 className="size-3.5" aria-hidden="true" />
      </IconButton>
    </div>
  );
}
