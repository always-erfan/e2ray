# Configuration Formats

e2ray treats imported configuration as untrusted input. The pipeline is:

```text
detect format → parse into raw/normalized profiles → extract secrets
→ normalize/validate → store profile in SQLite + secrets in vault
```

Import errors and warnings are returned to the UI (detected format, count, per-line
errors, non-fatal warnings). Unknown or unsupported entries are reported rather
than silently discarded.

## Supported formats

| Format | Detection / examples | Notes |
| --- | --- | --- |
| Share links | `vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`, `http://`, `hysteria2://`/`hy2://`, `tuic://`, `ssh://`, `wireguard://` | One or more links separated by newlines or whitespace. Fragment becomes the profile name; credentials are split out. |
| Base64 subscriptions | Base64 of newline-separated share links | Source is recorded as subscription and tagged with `SubscriptionID`; also handles plain subscriptions. |
| sing-box JSON | JSON with `outbounds` and sing-box-style outbound fields | Extracts proxy outbounds; supports VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, WireGuard, Hysteria2, TUIC where representable. |
| Xray JSON | JSON with Xray `protocol`/`settings` (`vnext`, `servers`) and `streamSettings` | Preserves raw config for the Xray adapter; extracts normalized profile fields for routing/credentials. |
| Clash / Meta / Hiddify YAML | `proxies:` list or Clash document (`mixed-port`, `proxy-providers`) | Supports trojan, vless, vmess, ss, socks5, http, hysteria2, tuic, wireguard entries; ws/grpc/h2 transport options and headers. |
| OpenVPN `.ovpn` | `client`, `remote`, `dev tun`, `proto`, `auth-user-pass`, inline `<ca>/<cert>/<key>` | Configuration is sanitized at connect time; inline keys/certs/passwords are stored in the vault, not in profile JSON. User scripts are disabled. |
| WireGuard `.conf` | `[Interface]` / `[Peer]` with `PrivateKey`, `Endpoint` | Private key stored in vault; endpoint parsed into server/port; peer public key, preshared key, allowed IPs, MTU, reserved, keepalive extracted. |
| OpenConnect | `<openconnect>`/`<anyconnect>` XML, `openconnect://`, or legacy key=value (`host=`, `protocol=`, `username=`) | Supports AnyConnect/GlobalProtect/etc. fields; credentials and certificates moved to vault. |
| Happ | `happ://add/<payload>`, `happ://crypt3/<payload>` | Detected as Happ formats; parsed when the payload is a supported configuration/URL. Encrypted Happ payloads require additional decryption support and are reported clearly if not decryptable. |
| NPV Tunnel | `npv://`/`npvt://` links | Detected as NPV format and converted when compatible. |
| NetMod | NetMod-style configuration/link payloads | Detected as NetMod format; converted where supported, otherwise reported. |

The exact set of protocols is defined by `internal/model` and `internal/config`.
Unrecognized payloads return `unknown` with an error rather than producing a bogus
profile.

## Share link mapping

Common fields map as follows:

- `vless://uuid@host:port?...#name`: UUID in `UUID`, TLS/REALITY settings in `TLS`,
  transport (`ws`, `grpc`, `tcp`, `http`, `httpupgrade`, `kcp`, `quic`, etc.) in
  `Transport`, flow in `Metadata["flow"]`.
- `vmess://base64(json)`: VMess host/port/UUID/alterId/security/network/TLS fields.
- `trojan://password@host:port?...`: password moves to the vault; `sni`, `type`,
  `path`, `host`, `alpn`, `allowInsecure` map to TLS/transport.
- `ss://base64(method:password)@host:port` or legacy base64: method and password
  split; password in vault.
- `socks://` / `http://user:pass@host:port`: username/password in vault.
- `hysteria2://password@host:port?...`: password, SNI, obfuscation fields.
- `tuic://uuid:password@host:port?...`: UUID and password, congestion/relay options.
- `ssh://user:pass@host:port?...`: username in profile, password in vault; optional
  private key via query/credential editor.
- `wireguard://privatekey@host:port?...`: private key in vault; public key,
  preshared key, address, MTU, reserved, keepalive in profile metadata/secrets.

## Credential separation

Sensitive values (`password`, `privateKey`, `passphrase`, `otpSecret`, client
cert/key, CA cert, TLS key, inline OpenVPN files, preshared WireGuard keys) are
removed from normalized profile metadata and stored in the vault. The vault maps
them to the profile ID. The frontend receives only a `hasCredentials` flag,
credential keys, and required/optional credential field descriptors.

The profile editor allows credentials to be added, updated, or removed. Required
fields are shown dynamically based on the protocol and existing secret state. OTP
fields are handled by the same challenge UI during connection when a profile needs
interactive authentication.

## Validation and limits

- Server hosts are checked for obvious invalid characters; ports must be
  `1..65535`.
- Required credentials are validated by the protocol adapter/challenge flow.
- Subscription payloads are bounded (8 MiB) and only `http`/`https` URLs are
  accepted. Redirects are followed with limits and conditional requests use
  `If-None-Match` / `If-Modified-Since`.
- XML/YAML/JSON parsing is defensive; malformed entries produce per-entry errors
  and warnings without stopping valid entries in the same payload.
- Imported profiles store their raw configuration (where needed by an adapter) in
  SQLite; sensitive parts are still scrubbed from returned profile objects.

## Examples

```text
vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#Example
```

```ini
[Interface]
PrivateKey = <private-key>
Address = 10.7.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = <peer-public-key>
AllowedIPs = 0.0.0.0/0
Endpoint = vpn.example.com:51820
```

```yaml
proxies:
  - name: "Example"
    type: trojan
    server: example.net
    port: 443
    password: "secret"
    sni: example.net
```
