# Contributing to e2ray

Thank you for helping improve e2ray.

## Development setup

1. Install Go 1.26 or newer and Node.js 24 with npm.
2. Install Wails v3 CLI (`v3.1.0`):
   ```bash
   go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
   ```
3. On Linux, install the GUI and helper build dependencies:
   ```bash
   sudo apt-get install libgtk-3-dev libwebkit2gtk-4.1-dev pkg-config build-essential
   ```
   Runtime packages for nftables/pkexec/polkit and systemd-resolved are expected on
   the target desktop.
4. Install frontend dependencies and build assets:
   ```bash
   cd frontend
   npm ci
   npm run build
   cd ..
   ```
5. Fetch and verify bundled engines:
   ```bash
   go run ./scripts/fetch-engines -all
   ```

Useful commands:

```bash
# Backend tests (Linux; gtk3 tag matches the shipped Linux build)
go test -tags gtk3 ./...
go vet -tags gtk3 ./...

# Frontend checks
cd frontend && npx tsc --noEmit && npm run build

# Linux desktop binary
go build -tags "production,gtk3" -o bin/e2ray .

# Windows amd64 cross-build
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production -o bin/e2ray.exe .
```

## Branching and commits

- Keep `main` stable. Develop on a feature branch, for example
  `feat/e2ray-universal-vpn-client`.
- Commit frequently in English using Conventional Commits:
  `feat(scope): ...`, `fix(scope): ...`, `test(scope): ...`, `docs: ...`,
  `chore(scope): ...`.
- Never commit credentials, private keys, personal configuration files, or local
  assistant tooling such as `.opencode`. Keep local-only exclusions in
  `.git/info/exclude` rather than adding `.opencode` to `.gitignore`.

## Code guidelines

- **Backend**: keep packages focused under `internal/`. Validate all external input
  (subscriptions, files, helper protocol, settings). Never log secrets. Any engine
  configuration must be generated in a private runtime directory and cleaned up.
- **Frontend**: reuse primitives from `frontend/src/components/ui`, keep components
  small and focused (target 60–70 lines), and use the CSS design tokens in
  `frontend/src/styles/index.css` so light and dark themes stay consistent.
- **Networking**: do not fake connection state, statistics, or success. Verification
  must be based on real interface checks, public-IP checks, and engine health.
  Privileged actions must go through the helper protocol.
- **Licensing**: any new bundled engine or asset must have a verified upstream URL,
  archived hash, binary hash, and license text before being added to the manifest.

## Tests

Add tests for every behavior change:

- pure logic and parser/normalizer validation;
- services with fake Wails bindings and `httptest` servers;
- manager lifecycle and engine configuration checks;
- supervisor process lifecycle on Unix;
- fetch/manifest verification logic;
- Linux helper rule generation and binary validation.

Clearly distinguish tests that use mocks or local processes from tests that require
real VPN connectivity or elevated privileges. Do not claim real end-to-end
connectivity was tested unless it was actually run on a real platform/session.

## Pull request checklist

- [ ] Tests added or updated and passing (`go test -tags gtk3 ./...`).
- [ ] `go vet -tags gtk3 ./...` clean.
- [ ] Frontend type-checks and builds (`npx tsc --noEmit && npm run build`).
- [ ] No secrets, `.opencode`, or fetched binaries committed.
- [ ] Engine manifest changes include verified archive and per-file SHA-256 hashes.
- [ ] Documentation updated for user-visible or operator-visible changes.
- [ ] Linux and Windows build paths remain valid.

## Reporting issues

Use GitHub issues for bugs and feature requests. For security issues, follow
[SECURITY.md](SECURITY.md) instead of opening a public issue.
