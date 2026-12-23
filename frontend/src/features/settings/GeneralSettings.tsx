import { LogOut, Minimize2, Monitor, Moon, PanelTop, Power } from "lucide-react";
import { Select } from "@/components/ui/Select";
import { Switch } from "@/components/ui/Switch";
import type { Settings } from "@/lib/api";
import { SettingRow } from "./SettingRow";
import { SettingsSection } from "./SettingsSection";

interface GeneralSettingsProps {
  draft: Settings;
  onChange: (patch: Partial<Settings>) => void;
}

export function GeneralSettings({ draft, onChange }: GeneralSettingsProps) {
  return (
    <SettingsSection title="General" description="Appearance and window behaviour." icon={Monitor}>
      <SettingRow label="Theme" description="Use a fixed theme or follow the operating system." htmlFor="setting-theme" icon={Moon}>
        <Select id="setting-theme" value={draft.theme} onChange={(event) => onChange({ theme: event.target.value })} className="w-32!">
          <option value="system">System</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </Select>
      </SettingRow>
      <SettingRow label="Launch at login" description="Start e2ray automatically when you sign in to your desktop." icon={Power}>
        <Switch checked={draft.launchAtLogin} onChange={(value) => onChange({ launchAtLogin: value })} label="Toggle launch at login" />
      </SettingRow>
      <SettingRow label="Start minimized" description="Open in the background without showing the main window." icon={Minimize2}>
        <Switch checked={draft.startMinimized} onChange={(value) => onChange({ startMinimized: value })} label="Toggle start minimized" />
      </SettingRow>
      <SettingRow label="Close to tray" description="Closing the window hides it while the VPN keeps running." icon={PanelTop}>
        <Switch checked={draft.closeToTray} onChange={(value) => onChange({ closeToTray: value })} label="Toggle close to tray" />
      </SettingRow>
      <SettingRow label="Confirm before quitting" description="Ask for confirmation before quitting while a tunnel is active." icon={LogOut}>
        <Switch
          checked={draft.confirmQuitWhileConnected}
          onChange={(value) => onChange({ confirmQuitWhileConnected: value })}
          label="Toggle quit confirmation"
        />
      </SettingRow>
    </SettingsSection>
  );
}
