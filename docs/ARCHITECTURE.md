# Architecture

## Overview

e2ray is a single desktop binary built with Wails v3. Go owns all privileged and
network behavior; React/TypeScript renders the UI and calls generated Wails
services. The frontend never touches files, sockets, or engine processes directly.

```text
┌──────────────────────────── React / TypeScript UI ────────────────────────────┐
│ Dashboard · Profiles · Subscriptions · Logs · Settings · Auth / Import dialogs │
└───────────────────────────────▲───────────────────────────────────────────────┘
                                │ Wails bindings + events
┌───────────────────────────────┴───────────────────────────────────────────────┐
│ Go services (internal/services)                                                │
│ AppService · ProfileService · SubscriptionService · ConnectionService          │
│ LogService · EngineService                                                     │
└───────┬───────────────┬───────────────┬───────────────┬───────────────────────┘
        │               │               │               │
┌───────▼──────┐ ┌──────▼───────┐ ┌─────▼──────┐ ┌──────▼─────────────┐
│ Manager      │ │ Storage      │ │ Vault      │ │ Logger             │
│ lifecycle,   │ │ SQLite WAL + │ │ OS keyring │ │ bounded ring +     │
│ auth, stats, │ │ migrations   │ │ + encrypted│ │ file + redaction   │
│ reconnect    │ │              │ │ fallback   │ │                    │
└───┬──────┬───┘ └──────────────┘ └────────────┘ └────────────────────┘
    │      │
    │      └──────────────► Config pipeline
    │                       detect → parse → normalize → validate
    │
    ├──────────────► Engine resolver + manifest verification
    │                 (sing-box, Xray, OpenVPN, OpenConnect, SSH)
    │
    └──────────────► Privileged helper client (Linux)
                      │ JSON over stdin/stdout
                      ▼
                 e2ray --helper (root)
                 ├─ validates binaries, launches engine session
                 ├─ nftables kill switch (inet e2ray)
                 ├─ nftables IPv6 leak protection (ip6 e2ray6)
                 ├─ DNS via resolvectl or /etc/resolv.conf
                 └─ cleanup on stop/error/signal/EOF/stale start
```

## Packages

| Path | Responsibility |
| --- | --- |
| `main.go` | CLI flags (`--helper`, `--helper-cleanup`, `--version`, `--help`), Wails startup, main window, system tray, window-close policy. |
| `internal/model` | Shared types: profiles, subscriptions, settings, connection status, logs, engine info. |
| `internal/config/{detect,parse,normalize,validate}` | Untrusted configuration detection and conversion into normalized profiles plus separated secrets. |
| `internal/credentials` | OS keyring integration and encrypted local vault fallback. |
| `internal/storage` | SQLite schema/migrations and CRUD for profiles, subscriptions, settings, history. |
| `internal/logger` | Bounded in-memory log buffer, optional file sink, secret registration and redaction patterns. |
| `internal/engine` | Resolver, manifest verification, engine contracts, process specs. |
| `internal/engine/{singbox,xray,openvpn,openconnect,ssh}` | Protocol-to-runtime configuration adapters. |
| `internal/engine/supervisor` | Local process sessions and Linux helper transport sessions. |
| `internal/privilege` | Linux privileged helper, nftables/DNS management, stale-state cleanup, helper client. |
| `internal/manager` | Connect/disconnect lifecycle, auth challenges, verification, counters, history, reconnect. |
| `internal/platform` | Interface checks, public-IP probes, server IP resolution, per-interface counters. |
| `internal/services` | Wails-bound services, event emission, settings validation, subscription updater, diagnostics. |
| `frontend/src` | React UI, design tokens, feature folders, hooks, persistent app context and auth dialog. |
| `scripts/fetch-engines` | Cross-platform Go downloader/verifier for pinned engine artifacts. |

## Connection lifecycle

1. **Validate request** — settings are loaded; profile and credentials are read from
   SQLite/vault. Missing required credentials create an interactive auth challenge
   rather than starting a partially configured engine.
2. **Prepare** — the engine adapter receives the profile, secrets, settings, TUN
   name, DNS list, and server IPs. It returns a `LaunchSpec` with generated runtime
   files and process specs.
3. **Resolve server IPs** — when kill switch or IPv6 leak protection is enabled, the
   server hostname is resolved before firewall rules are installed.
4. **Start session** — on Linux the manager connects to the privileged helper
   (`pkexec`, direct root helper launch, or non-interactive `sudo` fallback) and
   starts the engine through the helper protocol. Local/direct mode is used for
   development or non-privileged tests.
5. **Arm protections** — the helper installs nftables rules before reporting
   `started`, so the UI never reports a protected connection before rules exist.
   DNS is applied asynchronously once the TUN interface is up.
6. **Verify** — the manager waits for the expected TUN interface, then performs a
   health-check HTTP request through the active route and compares the observed
   public IP. Only then is `Verified` set and state moved to `connected`.
7. **Monitor** — traffic counters are sampled from the TUN interface (or engine
   stats endpoint where applicable), auth prompts are handled, and reconnects use
   bounded attempts.
8. **Disconnect / failure / crash** — the engine process group is terminated,
   nftables tables and DNS changes are reverted, and state returns to disconnected
   or failed. If the helper crashes, the next helper launch or
   `e2ray --helper-cleanup` removes stale tables and restores resolver state from
   `/run/e2ray/state.json`.

## Threading and events

- `Manager` owns a mutex-protected connection generation counter. Events from stale
  attempts are dropped so a late callback cannot overwrite a newer session.
- Status updates are emitted as `connection:status`; logs as `log:entry`; logs
  clearing as `logs:cleared`; subscription updates and profile updates use their
  own events. The frontend reconstructs state from `GetBootstrap()` and subscribes
  to events via Wails runtime.
- Wails service methods are safe to call concurrently; storage uses SQLite WAL mode
  and connections are serialized appropriately.

## Privilege boundary

The helper is a separate invocation of the same binary (`e2ray --helper`). It:

- requires root and cleans stale state at startup;
- reads line-delimited JSON commands (`ping`, `start`, `stop`, `stdin`, `killswitch`,
  `ipv6leak`, `dns`, `restore`);
- validates binary paths, interface names, IPs, and arguments;
- strips dangerous loader environment variables before launching engines;
- runs the engine in its own session/process group so stop kills the whole tree;
- always restores network state on shutdown, stdin EOF, or signals.

Direct mode (`E2RAY_PRIVILEGE_DIRECT=1`) exists for development/testing and does
not enforce firewall/DNS protections. Kill switch and IPv6 leak protection warnings
are surfaced to the UI when they cannot be enforced.

## Frontend structure

- `src/features/*` contains page-level features (dashboard, profiles,
  subscriptions, logs, settings, auth dialog).
- `src/components/ui/*` holds reusable primitives.
- `src/styles/index.css` defines design tokens for light/dark themes.
- `src/lib/bootstrap.ts` maps Wails generated models to frontend state; generated
  bindings live in `frontend/bindings`.
- Components are kept small and focused, typically 60–70 lines, and reuse hooks and
  context rather than duplicating state.

## Test strategy

- Unit tests cover parsing/normalization/validation, resolver/manifest behavior,
  engine config generation, helper rule generation/binary validation, settings
  validation, platform utilities, and fetch/manifest verification.
- Service tests use a fake `appBinding` and `httptest` servers; they verify settings,
  autostart integration/rollback, subscriptions, profiles, logs, and history.
- Supervisor tests spawn harmless local shell processes and verify line events,
  exit events, cancellation, and stop cleanup.
- Privilege tests assert generated nftables text and validation logic without
  requiring root. Real nftables, DNS, TUN, and VPN connectivity are intentionally
  not simulated as success.
