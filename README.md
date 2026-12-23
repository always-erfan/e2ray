# e2ray

<p align="center">
  <img src="logo.png" alt="e2ray logo" width="180" />
</p>

**e2ray** is a universal desktop VPN client for Windows 10/11 x64 and Linux x64.
It builds real system-wide TUN connections, keeps credentials out of profile data,
manages subscriptions, and bundles its primary proxy engines with pinned SHA-256
verification.

Built with Go, Wails v3, React, TypeScript, Vite, Tailwind CSS, and SQLite.

## Features

- **Real system-wide VPN via TUN** — sing-box is the primary engine. Xray is used
  as a fallback for transports such as XHTTP, with a bundled sing-box TUN frontend.
- **Protocols** — VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, WireGuard,
  Hysteria2, TUIC, OpenVPN, OpenConnect, and SSH (built-in tunnel).
- **Import formats** — share links, base64 subscriptions, sing-box JSON, Xray JSON,
  Clash/Meta/Hiddify YAML, OpenVPN `.ovpn`, WireGuard `.conf`, OpenConnect
  XML/key-value, Happ add links (encrypted Happ links are detected and reported
  when no provider key is available), NPV Tunnel, and NetMod files.
- **Subscriptions** — ETag/Last-Modified caching, scheduled auto-update, error
  reporting, enable/disable, and per-subscription interval overrides.
- **Credential vault** — passwords, private keys, certificates, OTP secrets, and
  inline OpenVPN material are stored in the OS credential vault with an encrypted
  local fallback; profile JSON returned to the UI never contains secrets.
- **Interactive authentication** — dynamic challenge dialogs for username/password,
  OTP, private keys, certificates, and selectable fields.
- **Leak protection** — Linux kill switch and IPv6 leak protection through nftables,
  DNS handling through systemd-resolved or `/etc/resolv.conf`, failure cleanup, and
  stale-state recovery.
- **Desktop UX** — dashboard, profiles, subscriptions, logs, settings, light/dark
  themes, tray integration, close-to-tray, start-minimized, auto-connect, and
  quit confirmation while connected.
- **Redacted logs** — structured logs with secret redaction, filtering, live tail,
  and export.

## Platform support

| Platform | Status |
| --- | --- |
| Linux x64 | Supported target. Requires GTK3 + WebKit2GTK 4.1. Privileged networking uses a helper launched through `pkexec` or `sudo`; nftables is required for kill switch/IPv6 rules. |
| Windows 10/11 x64 | Supported target. WebView2 runtime is bootstrapped by the installer. **Kill switch and IPv6 leak protection are not yet implemented on Windows** and the UI reports this limitation. |

### Engines

| Engine | Bundled | Notes |
| --- | --- | --- |
| sing-box `1.14.11` | Yes, Linux and Windows amd64 | Primary engine. Archive and binary hashes are pinned in `engines/manifest.json`. |
| Xray `26.12.22` | Yes, Linux and Windows amd64 | Fallback engine for XHTTP and similar transports. |
| SSH | Built-in | In-process Go SSH tunnel, exposed through a TUN frontend. |
| OpenVPN | Linux package dependency; optional system binary on Windows | Official upstream does not provide pinned standalone Windows binaries; install OpenVPN separately on Windows if needed. |
| OpenConnect | Linux package dependency; optional system binary on Windows | Official upstream does not provide pinned standalone Windows binaries; install OpenConnect separately on Windows if needed. |

Engine details, licenses, and verification procedures are in
[docs/ENGINES.md](docs/ENGINES.md).

## Download and install

Release artifacts are built by `.github/workflows/release.yml` when a tag such
as `v1.0.0` is pushed:

- Linux: `.deb`, `.rpm`, Arch package, portable `.tar.gz`, and AppImage build script.
- Windows: NSIS installer and portable `.zip`.

The Linux packages include the pinned engine binaries, manifest, and license files
under `/usr/local/share/e2ray/engines`. The Windows installer/portable bundle places
engines next to `e2ray.exe` under `engines/`.

If no GitHub release has been published yet, build from source using
[docs/BUILDING.md](docs/BUILDING.md).

## Security

- No telemetry. The telemetry setting is forced off and cannot be enabled.
- Secrets never appear in profile JSON, logs, or generated engine configurations
  outside their runtime files.
- The Linux helper accepts a narrow JSON protocol, validates absolute engine binary
  paths against an allowlist, rejects unsafe environment variables, and cleans up
  firewall/DNS state on exit, signal, or the next privileged launch.
- Third-party engines are downloaded only from pinned release URLs and verified
  against SHA-256 hashes in `engines/manifest.json`.

See [SECURITY.md](SECURITY.md) for reporting and threat-model details.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Engines and verification](docs/ENGINES.md)
- [Configuration formats](docs/CONFIGURATION-FORMATS.md)
- [Networking and kill switch](docs/NETWORKING.md)
- [Building and testing](docs/BUILDING.md)
- [Releasing](docs/RELEASING.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Contributing](CONTRIBUTING.md)

## Verification status

Automated Go unit/integration tests (using mocks, `httptest`, and local non-VPN
processes where appropriate), `go vet`, frontend type checking, and the frontend
production build pass in the development environment. A Linux `.deb` package was
built and inspected to confirm bundled engines and metadata.

Real TUN connectivity against a live VPN server, privileged firewall/DNS behavior
under `pkexec`/`sudo`, Windows runtime behavior, and Windows installer execution
require a real desktop/session and network and have not been executed in the
development container. Do not treat a green unit-test run as proof of real VPN
connectivity; see [docs/BUILDING.md](docs/BUILDING.md#test-scope-and-limitations)
and [docs/RELEASING.md](docs/RELEASING.md).

## License

e2ray is licensed under the MIT License. Bundled third-party engines and their
companion files retain their own licenses; see [docs/ENGINES.md](docs/ENGINES.md).
