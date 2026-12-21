import { Settings2 } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Select } from "@/components/ui/Select";
import type { Profile } from "@/lib/api";

interface ProfilePickerProps {
  profiles: Profile[];
  selectedId: string;
  onSelect: (id: string) => void;
  onManageProfiles: () => void;
}

export function ProfilePicker({ profiles, selectedId, onSelect, onManageProfiles }: ProfilePickerProps) {
  return (
    <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
      <label htmlFor="dashboard-profile" className="sr-only">
        Profile
      </label>
      <Select
        id="dashboard-profile"
        value={selectedId}
        onChange={(event) => onSelect(event.target.value)}
        disabled={profiles.length === 0}
        className="sm:max-w-xs"
      >
        {profiles.length === 0 && <option value="">No profiles available</option>}
        {profiles.map((profile) => (
          <option key={profile.id} value={profile.id}>
            {profile.favorite ? "★ " : ""}
            {profile.name}
          </option>
        ))}
      </Select>
      <Button variant="ghost" size="sm" onClick={onManageProfiles} icon={<Settings2 className="size-4" aria-hidden="true" />}>
        Manage profiles
      </Button>
    </div>
  );
}
