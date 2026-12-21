import { useApp } from "@/context/AppContext";
import type { Profile } from "@/lib/api";
import { engineLabel, protocolLabel, stateMeta } from "@/lib/labels";
import { ConnectionStatusExtra } from "./ConnectionStatusExtra";
import { ProfilePicker } from "./ProfilePicker";

interface ConnectionSummaryProps {
  profiles: Profile[];
  loading: boolean;
  selectedId: string;
  onSelect: (id: string) => void;
  onManageProfiles: () => void;
}

export function ConnectionSummary({ profiles, loading, selectedId, onSelect, onManageProfiles }: ConnectionSummaryProps) {
  const { status } = useApp();
  const meta = stateMeta(status.state);
  const selected = profiles.find((profile) => profile.id === selectedId) ?? null;
  const target = profiles.find((profile) => profile.id === status.profileId) ?? selected;
  const server = status.server || (target ? `${target.server}:${target.port}` : "");
  const description = target
    ? `${protocolLabel(target.protocol)} · ${server} · ${engineLabel(status.engine || target.engine)}`
    : loading
      ? "Loading profiles…"
      : "Import a profile to get started.";

  return (
    <div className="min-w-0 space-y-4">
      <div>
        <p className="text-[11px] font-semibold uppercase tracking-wider text-faint">
          {meta.active ? "Active tunnel" : "Ready to connect"}
        </p>
        <h2 className="mt-1 truncate font-display text-2xl font-semibold tracking-tight text-text">
          {status.profileName || (loading ? "Loading profiles…" : target?.name || "No profile selected")}
        </h2>
        <p className="mt-1 truncate text-sm text-muted">{description}</p>
      </div>
      {!meta.active && (
        <ProfilePicker profiles={profiles} selectedId={selectedId} onSelect={onSelect} onManageProfiles={onManageProfiles} />
      )}
      <ConnectionStatusExtra status={status} meta={meta} />
    </div>
  );
}
