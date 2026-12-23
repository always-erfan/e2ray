# Engines

## Summary

| Engine | Bundled | Version | License | Artifact platforms |
| --- | --- | --- | --- | --- |
| sing-box | Yes, verified from manifest | `1.14.11` | GPL-3.0-or-later (with upstream naming restriction) | `linux-amd64`, `windows-amd64` |
| Xray-core | Yes, verified from manifest | `26.12.22` | MPL-2.0 | `linux-amd64`, `windows-amd64` |
| SSH | Built-in Go implementation | built-in | MIT (project code) | all |
| OpenVPN | No; system binary | detected at runtime | GPL-2.0 | Linux package dependency; optional system install on Windows |
| OpenConnect | No; system binary | detected at runtime | LGPL-2.1 | Linux package dependency; optional system install on Windows |

Why OpenVPN and OpenConnect are not bundled by the manifest: upstream OpenVPN
publishes Windows installers rather than pinned standalone binaries, and upstream
OpenConnect does not publish official Windows binaries. To avoid shipping
unverifiable or stale third-party binaries, e2ray pins and verifies the engines
that have official, platform-specific release archives (sing-box and Xray). Linux
packages declare `openvpn` and `openconnect` as package dependencies so they are
installed automatically when those protocols are needed. On Windows, those two
optional adapters require a separately installed OpenVPN/OpenConnect client.
Bundled sing-box and Xray cover the primary protocols and transports.

## Pinned binaries and hashes

The authoritative manifest is [`engines/manifest.json`](../engines/manifest.json).
It records release archive URLs, archive sizes/SHA-256 hashes, and the extracted
file hashes and permissions. `scripts/fetch-engines` verifies both levels before
installing anything.

### sing-box 1.14.11

- Source: <https://github.com/SagerNet/sing-box/releases/tag/v1.14.11>
- Homepage: <https://sing-box.sagernet.org/>
- License: GPL-3.0-or-later (plus upstream name/association restriction).
- Linux amd64 archive:
  `sing-box-1.14.11-linux-amd64.tar.gz` (30,321,628 bytes)
  SHA-256 `4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec`
  - `sing-box` SHA-256 `3e061edbe5b44c1d6fcaa56858ed68bd3dec500151c2d183f7788dbc130b04a5`
  - `libcronet.so` SHA-256 `fcc7c263c15e4276a315dc094f584f8737874387d06830fd9c29e3acf7a44aa9`
  - `LICENSE` -> `LICENSE-sing-box`
- Windows amd64 archive:
  `sing-box-1.14.11-windows-amd64.zip` (31,399,608 bytes)
  SHA-256 `8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405`
  - `sing-box.exe` SHA-256 `221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6`
  - `libcronet.dll` SHA-256 `605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2`
  - `LICENSE` -> `LICENSE-sing-box`

### Xray-core 26.12.22

- Source: <https://github.com/XTLS/Xray-core/releases/tag/v26.12.22>
- Homepage: <https://github.com/XTLS/Xray-core>
- License: MPL-2.0; Windows archive also includes Wintun under the Wintun
  prebuilt-binary license (`LICENSE-xray-Wintun`).
- Linux amd64 archive: `Xray-linux-64.zip` (17,103,934 bytes)
  SHA-256 `70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e`
  - `xray` SHA-256 `1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd`
  - `geoip.dat`, `geosite.dat`, `LICENSE` -> `LICENSE-xray`
- Windows amd64 archive: `Xray-windows-64.zip` (17,059,899 bytes)
  SHA-256 `911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d`
  - `xray.exe` SHA-256 `ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb`
  - `geoip.dat`, `geosite.dat`, `wintun.dll`, `LICENSE` -> `LICENSE-xray`,
    `LICENSE-Wintun` -> `LICENSE-xray-Wintun`

## Fetching and runtime verification

```bash
# Fetch every pinned platform into engines/bin/<os>-<arch>
go run ./scripts/fetch-engines -all

# Fetch one platform
go run ./scripts/fetch-engines -os linux -arch amd64
go run ./scripts/fetch-engines -os windows -arch amd64
```

The downloader:

1. reads `engines/manifest.json`;
2. skips files that already match their pinned hashes/sizes;
3. downloads the archive over HTTP(S) with a timeout;
4. verifies archive size and SHA-256 before opening it;
5. extracts only the pinned archive entries to temporary files;
6. verifies each extracted file's size and SHA-256 and applies its mode;
7. atomically renames files into `engines/bin/<os>-<arch>/`;
8. fails without installing partial files if any check fails.

At runtime, `engine.Resolver` searches (in order):

1. `E2RAY_ENGINES_DIR`, if set;
2. `<executable dir>/engines`;
3. `<executable dir>/../share/e2ray/engines` (Linux packages/AppImage);
4. `<executable dir>/../lib/e2ray/engines`;
5. `<data dir>/engines`;
6. `./engines/bin/<os>-<arch>` and `./engines/bin` (repository development; only
   used when the working directory contains a `go.mod`).

`engine.LoadManifest` loads `manifest.json` from the executable's engines directory,
the repository `engines/manifest.json` when run from a Go module root, or a search
root. A located binary is marked
`verified=true` only when its SHA-256 matches the manifest for the current platform.
An unverified or system binary is still listed for diagnostics but is not presented
as a pinned bundle.

## Bundled file locations in packages

- **Linux package/AppImage:** `/usr/local/share/e2ray/engines/` (package) or
  `<AppDir>/usr/share/e2ray/engines/` (AppImage). The resolver reaches this via
  `<executable dir>/../share/e2ray/engines` from `/usr/local/bin/e2ray` (packages)
  or `usr/bin/e2ray` (AppImage).
- **Windows installer/portable:** `$INSTDIR\engines\` or `engines\` beside
  `e2ray.exe`.
- License files are installed alongside the binaries and are also listed in
  `docs/ENGINES.md` and `engines/manifest.json`.

## Engine capabilities

- **sing-box** (`engine/singbox`): primary TUN engine; VLESS, VMess, Trojan,
  Shadowsocks, SOCKS, HTTP, WireGuard, Hysteria2, TUIC; TUN inbound with
  auto-route/strict-route; optional Clash API for stats.
- **Xray** (`engine/xray`): fallback for XHTTP and other transports; runs Xray with
  a loopback SOCKS inbound and a bundled sing-box TUN frontend forwarding into it.
- **SSH** (`engine/ssh`): in-process Go SSH client with SOCKS frontend and
  sing-box TUN frontend for system-wide routing; supports password/private key and
  TOTP challenges.
- **OpenVPN** (`engine/openvpn`): sanitizes user `.ovpn` configuration, disables
  script execution, pins `dev` name/type, inlines additional certificates/keys into
  private runtime files, and launches the system binary as a TUN process.
- **OpenConnect** (`engine/openconnect`): supports XML and legacy key-value
  configuration, interactive credential/TOTP flow, and launches the system binary
  in TUN mode.

## Updating an engine

1. Confirm the upstream release URL and license for every new file.
2. Download the release archive, verify it against upstream-published hashes or
   release metadata, and record the archive size/hash.
3. Compute the SHA-256 and size of each file to bundle (binary and required
   companion libraries/data/license files).
4. Update `engines/manifest.json` and `docs/ENGINES.md`.
5. Run `go run ./scripts/fetch-engines -all` twice: first to install, second to
   verify idempotent skip behavior.
6. Run `go test -tags gtk3 ./...`, build both Linux and Windows targets, and
   inspect a generated package to confirm files land in the expected directory.
7. In a real desktop environment, connect with each supported protocol and verify
   interface creation, public IP, DNS, firewall rules, and cleanup.
