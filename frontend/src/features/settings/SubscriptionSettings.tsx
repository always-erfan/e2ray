import { Clock, Rss } from "lucide-react";
import { NumberField } from "@/components/ui/NumberField";
import { Switch } from "@/components/ui/Switch";
import type { Settings } from "@/lib/api";
import { SettingRow } from "./SettingRow";
import { SettingsSection } from "./SettingsSection";

interface SubscriptionSettingsProps {
  draft: Settings;
  onChange: (patch: Partial<Settings>) => void;
}

export function SubscriptionSettings({ draft, onChange }: SubscriptionSettingsProps) {
  return (
    <SettingsSection title="Subscriptions" description="Default schedule for remote profile feeds." icon={Rss}>
      <SettingRow label="Automatic updates" description="Refresh enabled subscriptions in the background on their schedule." icon={Rss}>
        <Switch
          checked={draft.subscriptionAutoUpdate}
          onChange={(value) => onChange({ subscriptionAutoUpdate: value })}
          label="Toggle automatic subscription updates"
        />
      </SettingRow>
      <SettingRow
        label="Default update interval"
        description="Used when a subscription does not define its own interval."
        htmlFor="setting-subscription-hours"
        icon={Clock}
      >
        <NumberField
          id="setting-subscription-hours"
          value={draft.subscriptionUpdateHours}
          min={1}
          max={168}
          suffix="hours"
          onChange={(value) => onChange({ subscriptionUpdateHours: value })}
        />
      </SettingRow>
    </SettingsSection>
  );
}
