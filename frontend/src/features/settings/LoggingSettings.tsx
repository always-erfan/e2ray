import { ScrollText } from "lucide-react";
import { Select } from "@/components/ui/Select";
import type { Settings } from "@/lib/api";
import { SettingRow } from "./SettingRow";
import { SettingsSection } from "./SettingsSection";

interface LoggingSettingsProps {
  draft: Settings;
  onChange: (patch: Partial<Settings>) => void;
}

export function LoggingSettings({ draft, onChange }: LoggingSettingsProps) {
  return (
    <SettingsSection title="Logging" description="Detail captured in the local log buffer and file." icon={ScrollText}>
      <SettingRow
        label="Log level"
        description="Debug is verbose and useful for troubleshooting. Logs always redact secrets."
        htmlFor="setting-log-level"
      >
        <Select
          id="setting-log-level"
          value={draft.logLevel}
          onChange={(event) => onChange({ logLevel: event.target.value })}
          className="w-32!"
        >
          <option value="debug">Debug</option>
          <option value="info">Info</option>
          <option value="warn">Warn</option>
          <option value="error">Error</option>
        </Select>
      </SettingRow>
    </SettingsSection>
  );
}
