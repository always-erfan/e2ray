# Releasing

Target release: **v1.0.0** (`v1.0.0` tag). This document describes the prepared
release process and what must be verified before publishing.

## Release workflow

The repository includes `.github/workflows/ci.yml` for continuous checks and
`.github/workflows/release.yml` for tag-driven releases.

Pushing a tag matching `v*.*.*` triggers `.github/workflows/release.yml`, which:

1. runs Linux tests/typecheck/build;
2. builds Linux amd64 binary and packages `.deb`, `.rpm`, and Arch Linux packages
   with `wails3 tool package`, including the pinned engines;
3. creates a Linux portable `.tar.gz` containing the binary, `engines/` files,
   `manifest.json`, and license files;
4. cross-builds Windows amd64 binary and portable `.zip` with `engines\` beside
   `e2ray.exe`;
5. builds the Windows NSIS installer on `windows-latest` using `makensis` and the
   fetched Windows engines;
6. publishes the artifacts to a GitHub Release for the tag with generated release
   notes and the existing `GITHUB_TOKEN`.

The workflow does not require external signing secrets. If code signing is desired,
configure it separately and keep private keys out of the repository.

## Pre-release checklist

Do not publish v1.0.0 unless each item is genuinely verified (and record exact
commands/results in release notes):

- [ ] `go test -tags gtk3 ./...` passes.
- [ ] `go vet -tags gtk3 ./...` passes.
- [ ] `cd frontend && npm ci && npx tsc --noEmit && npm run build` passes.
- [ ] `go run ./scripts/fetch-engines -all` passes and re-run reports all files
      verified.
- [ ] `go build -tags "production,gtk3" -o bin/e2ray .` succeeds.
- [ ] `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production -o bin/e2ray.exe .`
      succeeds.
- [ ] Linux package inspected to confirm engines, manifest, licenses, desktop file,
      icon, dependencies, and binary are present.
- [ ] Windows installer/portable archive inspected to confirm `engines\` layout.
- [ ] Real desktop Linux test: connect with a real profile; verify TUN interface,
      public IP change, DNS, kill switch, IPv6 leak protection (if enabled), traffic
      counters, disconnect cleanup, and crash/stale cleanup via `--helper-cleanup`.
- [ ] Real Windows 10/11 x64 test: connect with real profiles; verify TUN routing,
      public IP change, tray/close/quit behavior; confirm warnings for unsupported
      Windows kill switch/IPv6 leak protection.
- [ ] At least one real OpenVPN/OpenConnect/SSH/sing-box/Xray connectivity test as
      applicable; document any protocol/OS combination not tested.
- [ ] `CHANGELOG.md` updated and version strings aligned (`build/config.yml`,
      `build/linux/nfpm/nfpm.yaml`, build ldflags).
- [ ] No secrets, fetched binaries, or `.opencode` files are tracked or attached to
      release assets except the pinned engine files inside intended release archives.

## Manual local release preparation

If GitHub Actions or push authentication is unavailable, prepare artifacts locally:

```bash
# Clean and build frontend
(cd frontend && npm ci && npx tsc --noEmit && npm run build)

# Fetch verified engines
go run ./scripts/fetch-engines -all

# Tests
go test -tags gtk3 ./...
go vet -tags gtk3 ./...

# Linux binary with version metadata
VERSION=1.0.0
COMMIT=$(git rev-parse --short HEAD)
DATE=$(LC_ALL=C date -u +%Y-%m-%dT%H:%M:%SZ)
go build -tags "production,gtk3" \
  -ldflags "-X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
  -o bin/e2ray .
./bin/e2ray --version

# Linux packages (example deb)
GIT_COMMITTER_NAME="e2ray" GIT_COMMITTER_EMAIL="dev@example.com" GOARCH=amd64 \
  wails3 tool package -name e2ray -format deb \
  -config ./build/linux/nfpm/nfpm.yaml -out ./bin
```

Create portable archives manually if needed by copying the binary plus the relevant
`engines/bin/<platform>` files into an `engines/` directory beside the binary, along
with `engines/manifest.json` and `LICENSE`/third-party license files.

## Publishing

Once a GitHub remote and authentication with push/release permission are available:

```bash
git tag -a v1.0.0 -m "e2ray v1.0.0"
git push origin v1.0.0
```

Alternatively, create a GitHub Release for tag `v1.0.0` with the built artifacts. If
authentication is not available in the current environment, report that external
authorization is required rather than claiming release publication.

## Honesty requirements

- Never state that a release exists unless the tag/release was actually pushed and
  verified.
- Do not mark release tests as passed if only unit tests ran. Real VPN connectivity
  and real Windows/Linux privileged behavior must be tested separately and reported
  explicitly.
