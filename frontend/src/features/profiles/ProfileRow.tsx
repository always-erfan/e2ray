import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import type { Profile } from "@/lib/api";
import { engineLabel, protocolLabel } from "@/lib/labels";
import { FavoriteButton } from "./FavoriteButton";
import { ProfileRowActionButtons, type ProfileRowActions } from "./ProfileRowActionButtons";

export type { ProfileRowActions };

interface ProfileRowProps {
  profile: Profile;
  busy: boolean;
  connected: boolean;
  blocked: boolean;
  actions: ProfileRowActions;
}

export function ProfileRow({ profile, busy, connected, blocked, actions }: ProfileRowProps) {
  const tags = profile.tags ?? [];
  return (
    <Card className="flex flex-wrap items-start gap-2.5 p-3.5 sm:flex-nowrap">
      <FavoriteButton profile={profile} busy={busy} actions={actions} />
      <div className="min-w-0 flex-1 space-y-1.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <h3 className="truncate text-sm font-semibold text-text">{profile.name}</h3>
          <Badge tone="primary">{protocolLabel(profile.protocol)}</Badge>
          <Badge tone="neutral">{engineLabel(profile.engine)}</Badge>
          {profile.group && <Badge tone="neutral">{profile.group}</Badge>}
          {connected && <Badge tone="success" dot>Connected</Badge>}
          {!profile.hasCredentials && <Badge tone="warning">Credentials needed</Badge>}
        </div>
        <p className="truncate font-mono text-xs text-muted">
          {profile.server}:{profile.port}
        </p>
        {profile.description && <p className="truncate text-xs text-faint">{profile.description}</p>}
        {tags.length > 0 && (
          <div className="flex flex-wrap gap-1">
            {tags.slice(0, 4).map((tag) => (
              <span key={tag} className="rounded bg-surface-2 px-1.5 py-0.5 text-[10px] text-muted">
                #{tag}
              </span>
            ))}
          </div>
        )}
      </div>
      <ProfileRowActionButtons profile={profile} busy={busy} connected={connected} blocked={blocked} actions={actions} />
    </Card>
  );
}
