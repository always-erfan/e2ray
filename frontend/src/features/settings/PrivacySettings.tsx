import { Globe, Lock, Network, ShieldCheck, Wifi } from "lucide-react";
import { Input } from "@/components/ui/Input";
import { Switch } from "@/components/ui/Switch";
import type { Settings } from "@/lib/api";
import { SettingRow } from "./SettingRow";
import { SettingsSection } from "./SettingsSection";

interface PrivacySettingsProps {
  draft: Settings;
  onChange: (patch: Partial<Settings>) => void;
}

export function PrivacySettings({ draft, onChange }: PrivacySettingsProps) {
  return (
    <SettingsSection
      title="Privacy & routing"
      description="Leak protection and routing boundaries for active sessions."
      icon={Lock}
    >
      <SettingRow
        label="Kill switch"
        description="Block non-tunnel traffic if the VPN drops. Linux uses nftables via the privileged helper; Windows requires an elevated app."
        icon={ShieldCheck}
      >
        <Switch checked={draft.killSwitch} onChange={(value) => onChange({ killSwitch: value })} label="Toggle kill switch" />
      </SettingRow>
      <SettingRow label="DNS leak protection" description="Route DNS through the tunnel and block plain DNS leaks." icon={Network}>
        <Switch
          checked={draft.dnsLeakProtection}
          onChange={(value) => onChange({ dnsLeakProtection: value })}
          label="Toggle DNS leak protection"
        />
      </SettingRow>
      <SettingRow label="IPv6 leak protection" description="Block IPv6 traffic while connected to IPv4-only tunnels." icon={Globe}>
        <Switch
          checked={draft.ipv6LeakProtection}
          onChange={(value) => onChange({ ipv6LeakProtection: value })}
          label="Toggle IPv6 leak protection"
        />
      </SettingRow>
      <SettingRow label="Allow LAN access" description="Keep local devices such as printers and routers reachable while connected." icon={Wifi}>
        <Switch checked={draft.allowLan} onChange={(value) => onChange({ allowLan: value })} label="Toggle LAN access" />
      </SettingRow>
      <SettingRow
        label="Custom DNS"
        description="Comma-separated resolvers (for example 1.1.1.1, 9.9.9.9 or tls://1.1.1.1). Leave blank for automatic selection."
        htmlFor="setting-custom-dns"
      >
        <Input
          id="setting-custom-dns"
          value={draft.customDns ?? ""}
          onChange={(event) => onChange({ customDns: event.target.value })}
          placeholder="1.1.1.1, 9.9.9.9"
          spellCheck={false}
          className="w-60!"
        />
      </SettingRow>
    </SettingsSection>
  );
}
