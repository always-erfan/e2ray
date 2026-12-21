import { useState } from "react";
import { PageHeader } from "@/components/ui/PageHeader";
import { useApp } from "@/context/AppContext";
import { useDebounced } from "@/hooks/useDebounced";
import { useProfileList } from "@/hooks/useProfileList";
import type { Profile } from "@/lib/api";
import type { PageId } from "@/types/navigation";
import { ProfileList } from "./ProfileList";
import { ProfilesDialogs } from "./ProfilesDialogs";
import { ProfileToolbar, type ProfileListFilter } from "./ProfileToolbar";
import type { ProfileRowActions } from "./ProfileRow";
import { useProfileActions } from "./useProfileActions";

const EMPTY_FILTER: ProfileListFilter = { query: "", group: "", engine: "", favoritesOnly: false, sort: "recent" };

export function ProfilesPage({ onNavigate }: { onNavigate: (page: PageId) => void }) {
  const { groups } = useApp();
  const [filter, setFilter] = useState<ProfileListFilter>(EMPTY_FILTER);
  const [importOpen, setImportOpen] = useState(false);
  const [editing, setEditing] = useState<Profile | null>(null);
  const [credentialsFor, setCredentialsFor] = useState<Profile | null>(null);
  const query = useDebounced(filter.query, 250);
  const { profiles, loading } = useProfileList({ ...filter, query });
  const actions = useProfileActions(onNavigate);
  const hasFilters = Boolean(filter.query || filter.group || filter.engine || filter.favoritesOnly);
  const reset = () => setFilter(EMPTY_FILTER);
  const rowActions: ProfileRowActions = {
    toggleFavorite: (profile) => void actions.toggleFavorite(profile),
    duplicate: (profile) => void actions.duplicate(profile),
    connect: (profile) => void actions.connect(profile),
    edit: setEditing,
    credentials: setCredentialsFor,
    remove: actions.setDeleting,
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Profiles" description="Manage imported VPN configurations, credentials and favorites." />
      <ProfileToolbar filter={filter} groups={groups} count={profiles.length}
        onChange={(patch) => setFilter((prev) => ({ ...prev, ...patch }))} onReset={reset} onImport={() => setImportOpen(true)} />
      <ProfileList profiles={profiles} loading={loading} busyId={actions.busyId} connectedId={actions.connectedId}
        active={actions.active} hasFilters={hasFilters} actions={rowActions}
        onImport={() => setImportOpen(true)} onReset={reset} />
      <ProfilesDialogs importOpen={importOpen} onCloseImport={() => setImportOpen(false)} editing={editing}
        onCloseEdit={() => setEditing(null)} credentialsFor={credentialsFor}
        onCloseCredentials={() => setCredentialsFor(null)} deleting={actions.deleting} deleteBusy={actions.deleteBusy}
        onConfirmDelete={() => void actions.remove()}
        onCloseDelete={() => { if (!actions.deleteBusy) actions.setDeleting(null); }} />
    </div>
  );
}
