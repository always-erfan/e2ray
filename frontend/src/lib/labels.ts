import { ConnectionState } from "@/lib/api";

export type BadgeTone = "neutral" | "primary" | "success" | "warning" | "danger";

export interface StateMeta {
  label: string;
  tone: BadgeTone;
  active: boolean;
  busy: boolean;
}

const PROTOCOL_LABELS: Record<string, string> = {
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  shadowsocks: "Shadowsocks",
  socks: "SOCKS5",
  http: "HTTP",
  wireguard: "WireGuard",
  hysteria2: "Hysteria2",
  tuic: "TUIC",
  openvpn: "OpenVPN",
  openconnect: "OpenConnect",
  ssh: "SSH",
};

const ENGINE_LABELS: Record<string, string> = {
  "sing-box": "sing-box",
  xray: "Xray",
  openvpn: "OpenVPN",
  openconnect: "OpenConnect",
  ssh: "SSH (built-in)",
};

const FORMAT_LABELS: Record<string, string> = {
  "share-link": "Share link",
  subscription: "Subscription",
  "sing-box-json": "sing-box JSON",
  "xray-json": "Xray JSON",
  "clash-yaml": "Clash YAML",
  openvpn: "OpenVPN config",
  openconnect: "OpenConnect config",
  wireguard: "WireGuard config",
  "happ-add": "Happ add",
  "happ-encrypted": "Happ encrypted",
  hiddify: "Hiddify",
  npv: "NPV Tunnel",
  netmod: "NetMod",
  unknown: "Unknown",
};

const STATE_META: Record<string, StateMeta> = {
  [ConnectionState.StateDisconnected]: { label: "Disconnected", tone: "neutral", active: false, busy: false },
  [ConnectionState.StatePreparing]: { label: "Preparing", tone: "primary", active: true, busy: true },
  [ConnectionState.StateAuthenticating]: { label: "Authentication", tone: "warning", active: true, busy: true },
  [ConnectionState.StateConnecting]: { label: "Connecting", tone: "primary", active: true, busy: true },
  [ConnectionState.StateConnected]: { label: "Connected", tone: "success", active: true, busy: false },
  [ConnectionState.StateReconnecting]: { label: "Reconnecting", tone: "warning", active: true, busy: true },
  [ConnectionState.StateDisconnecting]: { label: "Disconnecting", tone: "neutral", active: true, busy: true },
  [ConnectionState.StateFailed]: { label: "Connection failed", tone: "danger", active: false, busy: false },
};

export function protocolLabel(protocol?: string | null): string {
  if (!protocol) return "Unknown";
  return PROTOCOL_LABELS[protocol] ?? protocol.toUpperCase();
}

export function engineLabel(engine?: string | null): string {
  if (!engine) return "—";
  return ENGINE_LABELS[engine] ?? engine;
}

export function formatLabel(format?: string | null): string {
  if (!format) return "Unknown";
  return FORMAT_LABELS[format] ?? format;
}

export function stateMeta(state?: string | null): StateMeta {
  return (state && STATE_META[state]) || STATE_META[ConnectionState.StateDisconnected];
}

export function vaultLabel(mode?: string | null): string {
  switch (mode) {
    case "system-keyring":
      return "System keyring";
    case "encrypted-file":
      return "Encrypted local vault";
    case "memory-only":
      return "Memory only (not persisted)";
    default:
      return mode || "Unknown";
  }
}

export function logLevelTone(level: string): BadgeTone {
  switch (level.toLowerCase()) {
    case "error":
      return "danger";
    case "warn":
      return "warning";
    case "info":
      return "primary";
    case "debug":
      return "neutral";
    default:
      return "neutral";
  }
}

export function checkTone(status: string): BadgeTone {
  switch (status) {
    case "pass":
      return "success";
    case "warn":
      return "warning";
    case "fail":
      return "danger";
    default:
      return "neutral";
  }
}
