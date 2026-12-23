# Security Policy

## Supported versions

Security fixes are developed for the latest release on the `main` branch. There is
no long-term support commitment for pre-1.0 development snapshots.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories for
`always-erfan/e2ray` rather than opening a public issue. Include:

- affected version/commit and platform;
- reproduction steps or a proof of concept;
- impact assessment;
- any suggested mitigation.

Do not include real credentials, private keys, or VPN server secrets in reports.
Use synthetic test configuration.

## Security design

- **Credential handling**: profile secrets are separated during parsing and stored
  in the OS credential vault (`go-keyring`) with an encrypted local vault fallback.
  Profile JSON exposed to the frontend is sanitized and contains no secrets.
- **Generated configs**: engine configuration files are written to private runtime
  directories. Logs redact patterns for passwords, tokens, private keys, and
  authorization headers, plus registered secret values.
- **Privileged helper (Linux)**: the helper runs with root only through
  `pkexec`/`sudo`. It communicates over stdin/stdout JSON, validates interface names
  and IP addresses, restricts launched binaries to `sing-box`, `xray`, `openvpn`, and
  `openconnect`, rejects symlink/name mismatches, blocks `LD_PRELOAD` and
  `LD_LIBRARY_PATH`, and cleans up child processes, nftables tables
  (`inet e2ray`, `ip6 e2ray6`), and DNS changes on stop, error, signal, EOF, or the
  next privileged launch.
- **Kill switch / DNS**: firewall rules allow only loopback, the tunnel interface,
  established/related traffic, DHCP, and explicit tunnel/DNS endpoints. DNS is
  configured through systemd-resolved when available; direct `/etc/resolv.conf`
  changes are backed up and restored and never overwrite a symlink.
- **Engine integrity**: bundled engines are fetched from pinned release URLs and
  verified at download and runtime against SHA-256 hashes in
  `engines/manifest.json`. License files and companion libraries are pinned too.
- **No telemetry**: the telemetry setting is forced to `false` and cannot be enabled.
- **Subscriptions**: only `http`/`https` URLs are accepted, redirects and response
  sizes are bounded, and downloaded profiles are parsed as untrusted input.

## Known limitations and security caveats

- **Windows kill switch and IPv6 leak protection are not implemented.** Enabling
  them on Windows produces a warning; they must not be treated as enforced.
- **OpenVPN/OpenConnect binaries are not hash-verified by the engine manifest** when
  loaded from the system path. On Linux they are installed by the package manager;
  on Windows they are optional user-installed dependencies. Prefer bundled sing-box
  or Xray profiles when engine integrity is required.
- **Development direct mode**: setting `E2RAY_PRIVILEGE_DIRECT=1` bypasses the Linux
  helper and must not be used in production. Kill switch and IPv6 leak protection
  are not enforced in direct mode.
- **Third-party engines**: sing-box, Xray, OpenVPN, OpenConnect, and Wintun retain
  their own security posture and license terms. Keep the manifest up to date and
  monitor upstream advisories.
- **Remote subscriptions contain sensitive data**: a subscription URL may embed
  credentials or tokens. Treat logs and exported data accordingly; e2ray masks URLs
  in the UI but the URL is stored in SQLite as needed for updates.
- **Real-world validation**: privileged firewall/DNS cleanup and crash recovery
  need to be verified on real Linux desktops and Windows hosts before a production
  release.
