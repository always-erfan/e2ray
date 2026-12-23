# Troubleshooting

## Linux privilege helper and connecting

### The app asks for authentication or connection fails immediately

The Linux helper (`e2ray --helper`) must run as root through `pkexec` or `sudo`.

- Ensure `pkexec` (polkit) is installed and a graphical polkit agent is running,
  or configure passwordless `sudo -n` for the binary if appropriate for your setup.
- Check logs in the app (Logs page) or the persisted log file path shown there.
- Run `./bin/e2ray --helper-cleanup` with elevation if previous state was left
  behind after a crash.

### "nft" / kill switch errors

Kill switch and IPv6 leak protection use nftables:

```bash
command -v nft
sudo nft list tables
```

Install nftables (`nftables` package) and ensure the kernel supports it. If nft is
missing, kill switch setup fails and the connection is aborted rather than silently
continuing unprotected.

### DNS fails or connection cannot resolve names

DNS is handled after the TUN interface appears:

- If `resolvectl` works, e2ray uses systemd-resolved; ensure `systemd-resolved` is
  active and `resolvectl status` works.
- Otherwise e2ray edits `/etc/resolv.conf`, backing it up to
  `/run/e2ray/resolv.conf.bak`. If `/etc/resolv.conf` is a symlink and
  `resolvectl` is unavailable, e2ray refuses to overwrite it and logs an error.
- Custom DNS settings must be comma-separated IP addresses (IPv4 or IPv6, for
  example `1.1.1.1, 9.9.9.9`); scheme URLs like `tls://` are rejected by settings
  validation.

### Stale firewall/DNS state after a crash or forced kill

Run the cleanup entry point with elevation:

```bash
pkexec /path/to/e2ray --helper-cleanup
# or
sudo /path/to/e2ray --helper-cleanup
```

This removes nftables tables `inet e2ray` and `ip6 e2ray6`, reverts DNS state from
`/run/e2ray/state.json`, and terminates a recorded engine process if still alive.
The helper also performs this cleanup automatically at the start of the next
privileged launch.

### "interface did not appear" or verification failed

- Check the engine log lines in the app; ensure another VPN/TUN service is not
  conflicting.
- Verify the profile server/port/credentials work outside e2ray.
- Xray and SSH profiles require the bundled sing-box binary for the TUN frontend;
  ensure both engines are available and verified in the engines/diagnostics view.
- The connectivity check contacts `api.ipify.org` (or the engine health URL). If
  outbound HTTP is blocked or DNS is broken, verification will fail even if a
  process started.

## Engines

### Bundled engines are missing or verification fails

Fetch from the pinned manifest:

```bash
go run ./scripts/fetch-engines -all
```

The downloader verifies both archive and per-file SHA-256 hashes. A mismatch or
network failure aborts without installing partial files. If using packages, confirm
`/usr/local/share/e2ray/engines` (Linux) or `engines\` beside `e2ray.exe` (Windows)
contains `sing-box`/`sing-box.exe`, `xray`/`xray.exe`, companion libraries/data,
`manifest.json`, and license files.

### OpenVPN or OpenConnect profile says engine unavailable

These engines are not bundled by the manifest:

- Linux packages depend on `openvpn` and `openconnect`, so install the package or
  install those dependencies manually if using an unpacked binary.
- On Windows, install OpenVPN/OpenConnect separately and ensure they are on `PATH`.
  Alternatively use protocols supported by bundled sing-box/Xray.

### Windows kill switch or IPv6 leak protection warning

These protections are currently implemented only by the Linux privileged helper.
On Windows the app warns when enabled; do not rely on them there. Use a profile
that carries all traffic through the TUN route and verify leaks independently if
needed.

## Importing configurations

- Unknown or malformed entries appear in the import errors list. Check that the
  content is one of the formats in [CONFIGURATION-FORMATS.md](CONFIGURATION-FORMATS.md).
- Encrypted Happ links (`happ://crypt*`) cannot be imported without the provider
  key; use a standard share link or the original subscription URL.
- Credential errors: open the profile's credentials editor and fill required fields.
  Secrets are stored in the OS vault and are not shown in profile JSON.
- Subscription update failures preserve existing profiles and record the error on
  card; check URL reachability, HTTP status, and ETag behavior.

## Frontend / desktop

- **Blank window on Linux:** install GTK3 and WebKit2GTK 4.1 runtime libraries
  (`libgtk-3-0`, `libwebkit2gtk-4.1-0` on Debian/Ubuntu) and ensure the binary was
  built with `-tags gtk3`.
- **Blank window on Windows:** install the Microsoft Edge WebView2 Runtime (the
  installer bootstraps it if missing).
- **Window closes unexpectedly:** enable close-to-tray in Settings if desired;
  otherwise closing the window quits unless a connected-session confirmation is
  active.
- **Start minimized/launch at login:** autostart enable/disable failures are
  reported instead of saving an inconsistent setting. Check desktop autostart
  permissions/tooling.

## Logs and diagnostics

Use the Logs page to filter by level/source, live-tail entries, and export a log
file. Secrets are redacted, but review exported logs before sharing publicly. The
dashboard diagnostics show database, data directory, platform, engine availability,
and settings-related checks. Include relevant redacted log lines and platform
details when reporting issues.
