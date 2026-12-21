import type { Profile, Settings } from "@/lib/api";
import { ConnectionSettings } from "./ConnectionSettings";
import { GeneralSettings } from "./GeneralSettings";
import { LoggingSettings } from "./LoggingSettings";
import { PrivacySettings } from "./PrivacySettings";
import { SubscriptionSettings } from "./SubscriptionSettings";

interface SettingsSectionsProps {
  draft: Settings;
  profiles: Profile[];
  onChange: (patch: Partial<Settings>) => void;
}

export function SettingsSections({ draft, profiles, onChange }: SettingsSectionsProps) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <GeneralSettings draft={draft} onChange={onChange} />
      <ConnectionSettings draft={draft} profiles={profiles} onChange={onChange} />
      <PrivacySettings draft={draft} onChange={onChange} />
      <div className="space-y-4">
        <SubscriptionSettings draft={draft} onChange={onChange} />
        <LoggingSettings draft={draft} onChange={onChange} />
      </div>
    </div>
  );
}
