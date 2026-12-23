import { Spinner } from "@/components/ui/Spinner";
import type { Profile } from "@/lib/api";
import { ProfileEmpty } from "./ProfileEmpty";
import { ProfileRow, type ProfileRowActions } from "./ProfileRow";

interface ProfileListProps {
  profiles: Profile[];
  loading: boolean;
  busyId: string;
  connectedId: string;
  active: boolean;
  hasFilters: boolean;
  actions: ProfileRowActions;
  onImport: () => void;
  onReset: () => void;
}

export function ProfileList(props: ProfileListProps) {
  const { profiles, loading, busyId, connectedId, active, hasFilters, actions } = props;
  if (loading && profiles.length === 0) return <Spinner className="py-16" label="Loading profiles" />;
  if (profiles.length === 0) {
    return <ProfileEmpty hasFilters={hasFilters} onImport={props.onImport} onReset={props.onReset} />;
  }

  return (
    <div className="space-y-2">
      {profiles.map((profile) => {
        const connected = connectedId === profile.id;
        return (
          <ProfileRow
            key={profile.id}
            profile={profile}
            busy={busyId === profile.id}
            connected={connected}
            blocked={active && !connected}
            actions={actions}
          />
        );
      })}
    </div>
  );
}
