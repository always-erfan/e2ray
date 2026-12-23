# Networking

## System-wide tunnel model

e2ray establishes VPN connectivity through a TUN interface so ordinary
applications are routed without per-application proxy configuration.

- **sing-box profiles:** sing-box creates the TUN interface directly with
  `auto_route` and `strict_route` in its generated configuration (default logical
  interface name `e2ray0`; actual device name is validated after start).
- **Xray profiles:** Xray runs a loopback SOCKS listener; a bundled sing-box
  instance runs the TUN frontend and forwards traffic to that SOCKS listener.
  This gives Xray-only transports (for example XHTTP) system-wide coverage.
- **SSH profiles:** the built-in Go SSH tunnel exposes a loopback SOCKS listener
  and uses the same sing-box TUN frontend for system-wide routing.
- **OpenVPN:** e2ray sanitizes the profile, pins `dev <tunName>` and `dev-type tun`,
  disables user scripts, and runs the system `openvpn` binary as a TUN process.
- **OpenConnect:** runs the system `openconnect` binary in TUN mode with credentials
  and one-time codes provided through the auth challenge flow.

The manager selects the engine and builds a `LaunchSpec`. Before starting, it
resolves the VPN server hostname to IP addresses when firewall rules need them.
Resolution and route setup happen before the helper reports the engine started.

## Linux privileged helper

Normal Linux operation does not run the UI as root. On connect, the app starts
`e2ray --helper`:

1. if the app is already root, the helper is launched directly;
2. otherwise `pkexec` is used when available;
3. otherwise non-interactive `sudo -n` is attempted.

The helper reads line-delimited JSON commands on stdin and writes JSON messages on
stdout. It owns privileged process startup and all firewall/DNS changes.

### Helper commands

- `start` — validate and start one engine process in a new session/process group.
- `stop` — SIGTERM the process group, then SIGKILL after a grace period.
- `stdin` — forward interactive input (for example OpenConnect/OpenVPN prompts).
- `killswitch` — install nftables output filtering for a tunnel interface.
- `ipv6leak` — install IPv6-only egress filtering (`ip6 e2ray6`).
- `dns` — configure resolver settings for the tunnel.
- `restore` — remove firewall tables and restore resolver state.

### Kill switch (Linux)

When `KillSwitch` is enabled, nftables table `inet e2ray` is created with an
output chain whose policy is `drop`. Allowed traffic includes:

- loopback interface `lo`;
- traffic on the tunnel interface (for example `e2ray0`);
- `ct state established,related`;
- resolved VPN server IPs;
- DNS traffic to configured DNS IPs on UDP/TCP port 53;
- DHCP client traffic (UDP 68 -> 67).

Rules are installed before the helper sends `started`, and deleted when the engine
exits, on `stop`/`restore`, on helper shutdown/signal/EOF, and by stale cleanup on
the next helper launch.

### IPv6 leak protection (Linux)

When `IPv6LeakProtection` is enabled, nftables table `ip6 e2ray6` drops IPv6 output
except loopback, the tunnel interface, link-local `fe80::/10`, DHCPv6 (UDP 546 ->
547), and resolved VPN server IPv6 addresses. This prevents IPv6 traffic from
bypassing an IPv4-only tunnel.

**Windows does not currently implement kill switch or IPv6 leak protection.** The
manager detects when these settings cannot be enforced (non-Linux or Linux direct
mode) and exposes a warning in connection status/logs.

### DNS

`DNSLeakProtection` (enabled by default) chooses DNS servers from settings/profile:
custom servers (validated as IP addresses) take precedence, then profile-specific
DNS, otherwise safe defaults used by the engine or helper.

Once the TUN interface is up, the Linux helper configures DNS:

1. If `resolvectl` works (systemd-resolved), it runs
   `resolvectl dns <iface> <servers...>`, sets the routing domain `~.`, and makes
   the interface the default route. Cleanup uses `resolvectl revert <iface>`.
2. Otherwise it backs up `/etc/resolv.conf` to `/run/e2ray/resolv.conf.bak`,
   writes the selected nameservers, and restores the backup on cleanup. It refuses
   to overwrite `/etc/resolv.conf` if it is a symlink and `resolvectl` is
   unavailable, avoiding corruption of systemd-resolved stub configuration.

State is persisted to `/run/e2ray/state.json` so a crashed session can be cleaned
up safely. `e2ray --helper-cleanup` (elevated) removes nftables tables, reverts DNS,
and terminates a recorded engine process if it is still alive.

### Process and binary safety

The helper:

- accepts absolute binary paths or resolves names via `PATH`;
- allows only `sing-box`, `xray`, `openvpn`, and `openconnect` (optionally `.exe`);
- resolves symlinks and rejects mismatched target names;
- requires the binary to be a regular executable file;
- rejects NUL bytes in arguments and `LD_PRELOAD`/`LD_LIBRARY_PATH` environment
  values;
- launches engines in a new process group/session and cleans up on exit or signal.

## Connection verification

The manager does not mark a connection verified just because a process started:

1. it waits for the expected TUN interface to exist and be up;
2. it fetches a public-IP health-check endpoint through the active route
   (`https://api.ipify.org?format=json` or the engine's configured health URL);
3. it records latency/public IP and compares it with the previously observed direct
   IP when available;
4. failed verification produces a warning/failure rather than a fake connected
   state.

Traffic counters are read from interface counters and/or engine statistics; if
statistics are unavailable they remain zero rather than being fabricated.

## Reconnect and failure behavior

- A generation counter guards all async status updates; late callbacks from an old
  attempt cannot overwrite a newer one.
- On unexpected engine exit while connected, auto-reconnect is attempted when
  enabled, up to `ReconnectAttempts`, with bounded delays. User-initiated disconnect
  stops reconnection.
- Firewall and DNS cleanup runs for normal disconnect, engine failure, helper
  crash (on next launch/cleanup), and application shutdown.
- Quitting while connected asks for confirmation when enabled; quitting hides to
  tray instead when close-to-tray is enabled.

## Development direct mode

Setting `E2RAY_PRIVILEGE_DIRECT=1` makes Linux launch engines without the helper
(or uses local supervisors). This is useful for development or tests without a
privilege prompt, but **no firewall, IPv6, or DNS leak protections are enforced**.
The manager surfaces a warning for unsupported leak protection in this mode.
