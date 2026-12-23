import { Clock, Network, RefreshCw, Wifi } from "lucide-react";
import { NumberField } from "@/components/ui/NumberField";
import { Select } from "@/components/ui/Select";
import { Switch } from "@/components/ui/Switch";
import type { Profile, Settings } from "@/lib/api";
import { SettingRow } from "./SettingRow";
import { SettingsSection } from "./SettingsSection";

interface ConnectionSettingsProps {
  draft: Settings;
  profiles: Profile[];
  onChange: (patch: Partial<Settings>) => void;
}

export function ConnectionSettings({ draft, profiles, onChange }: ConnectionSettingsProps) {
  const autoId = draft.autoConnectProfileId ?? "";
  const missing = autoId !== "" && !profiles.some((profile) => profile.id === autoId);

  return (
    <SettingsSection title="Connection" description="Startup behaviour and recovery when a tunnel drops." icon={Wifi}>
      <SettingRow
        label="Auto-connect profile"
        description="Connect to this profile when e2ray starts."
        htmlFor="setting-auto-profile"
        icon={Network}
      >
        <Select
          id="setting-auto-profile"
          value={autoId}
          onChange={(event) => onChange({ autoConnectProfileId: event.target.value })}
          className="w-48!"
        >
          <option value="">Don't auto-connect</option>
          {missing && <option value={autoId}>Unavailable profile</option>}
          {profiles.map((profile) => (
            <option key={profile.id} value={profile.id}>
              {profile.name}
            </option>
          ))}
        </Select>
      </SettingRow>
      <SettingRow label="Auto reconnect" description="Retry automatically if an established tunnel drops unexpectedly." icon={RefreshCw}>
        <Switch checked={draft.autoReconnect} onChange={(value) => onChange({ autoReconnect: value })} label="Toggle auto reconnect" />
      </SettingRow>
      <SettingRow label="Reconnect attempts" description="Maximum retries before reporting failure. Zero disables retries." htmlFor="setting-reconnect-attempts" icon={Clock}>
        <NumberField
          id="setting-reconnect-attempts"
          value={draft.reconnectAttempts}
          min={0}
          max={20}
          suffix="attempts"
          onChange={(value) => onChange({ reconnectAttempts: value })}
        />
      </SettingRow>
      <SettingRow label="Connection timeout" description="How long to wait for the engine and tunnel verification." htmlFor="setting-timeout" icon={Clock}>
        <NumberField
          id="setting-timeout"
          value={draft.connectionTimeoutSeconds}
          min={10}
          max={180}
          suffix="seconds"
          onChange={(value) => onChange({ connectionTimeoutSeconds: value })}
        />
      </SettingRow>
    </SettingsSection>
  );
}
