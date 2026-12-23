# Changelog

All notable changes to e2ray are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-23 (prepared; pending real-platform verification and publication)

### Added

- Wails v3 desktop application with React, TypeScript, Vite, and Tailwind CSS UI.
- Dashboard, profiles, subscriptions, logs, and settings views with light/dark
  themes, tray integration, close-to-tray, start-minimized, auto-connect, and
  connected-quit confirmation.
- SQLite storage with migrations for profiles, subscriptions, settings, and
  connection history.
- Credential vault using the OS keyring with an encrypted local fallback.
- Configuration detection/parsing/normalization for share links, subscriptions,
  sing-box/Xray JSON, Clash/Hiddify YAML, OpenVPN, WireGuard, OpenConnect, Happ,
  NPV Tunnel, and NetMod.
- Engine adapters for sing-box, Xray, OpenVPN, OpenConnect, and built-in SSH.
- Privileged Linux helper with nftables kill switch, IPv6 leak protection, DNS
  management through systemd-resolved or `/etc/resolv.conf`, stale-state cleanup,
  and strict binary allowlisting.
- Process supervisor, connection lifecycle verification, traffic counters, history,
  automatic reconnect, and interactive authentication challenges.
- Pinned engine manifest and `scripts/fetch-engines` downloader/verifier for
  sing-box 1.14.11 and Xray 26.12.22 on Linux/Windows amd64.
- Linux packaging with bundled engines (`deb`, `rpm`, Arch), AppImage build script,
  Windows NSIS installer updates, CI workflow, and release workflow.

### Known limitations

- Windows kill switch and IPv6 leak protection are not implemented; the app warns
  when they are enabled on unsupported platforms/modes.
- OpenVPN and OpenConnect rely on system binaries. Linux packages depend on them,
  but Windows users must install them separately if those protocols are required.
- Real VPN/TUN connectivity and real privileged helper execution must be verified
  on actual Linux and Windows desktops against a test VPN server before publishing
  a release.
