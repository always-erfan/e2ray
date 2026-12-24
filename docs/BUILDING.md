# Building and Testing

## Prerequisites

- **Go 1.26+** (`go.mod` requires Go 1.26).
- **Node.js 24 + npm**.
- **Wails v3 CLI `v3.1.0`**:
  ```bash
  # Linux: build the CLI with the GTK3/WebKit2GTK 4.1 stack.
  go install -tags gtk3 github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  # Windows:
  go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0
  ```
- **Linux build dependencies** (Ubuntu/Debian names):
  ```bash
  sudo apt-get install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
  ```
  The Linux desktop build uses `-tags gtk3` (GTK3 + WebKit2GTK 4.1).
- **Windows**: Go and Node are enough for cross-compiling with
  `CGO_ENABLED=0`; the Wails WebView2 runtime is installed/bootstrapped by the
  installer at runtime.

## Build flow

1. Build frontend assets. The Go binary embeds `frontend/dist`:
   ```bash
   cd frontend
   npm ci
   npx tsc --noEmit
   npm run build
   cd ..
   ```
2. Fetch and verify pinned engines:
   ```bash
   go run ./scripts/fetch-engines -all
   # or one target:
   go run ./scripts/fetch-engines -os linux -arch amd64
   go run ./scripts/fetch-engines -os windows -arch amd64
   ```
   Outputs go to `engines/bin/<os>-<arch>/` and are ignored by git.
3. Build the app:

   **Linux native (GTK3):**
   ```bash
   go build -tags "production,gtk3" -o bin/e2ray .
   ./bin/e2ray --version
   ```

   **Windows amd64 cross-build:**
   ```bash
   GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
     go build -tags production -o bin/e2ray.exe .
   ```

   Optional version metadata:
   ```bash
   go build -tags "production,gtk3" \
     -ldflags "-X main.version=1.0.0 -X main.commit=$(git rev-parse --short HEAD) -X main.date=$(LC_ALL=C date -u +%Y-%m-%dT%H:%M:%SZ)" \
     -o bin/e2ray .
   ```

The Taskfile targets in `Taskfile.yml`, `build/linux/Taskfile.yml`, and
`build/windows/Taskfile.yml` automate these steps when Task is installed (the Wails
CLI can run them via `wails3 task`). They fetch engines before compiling and use
`gtk3` tags for Linux builds. Docker cross-build (`build/docker/Dockerfile.cross`)
also adds `gtk3` for Linux targets.

## Tests and checks

```bash
# Backend tests and vet (Linux, gtk3 build tags)
go test -tags gtk3 ./...
go vet -tags gtk3 ./...

# Frontend typecheck and production build
cd frontend
npx tsc --noEmit
npm run build
```

Cross-platform compile checks:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags production ./...
```

### Test scope and limitations

The automated suite includes:

- **Real logic, no VPN:** parsing/normalization/validation, engine config
  generation, resolver/manifest verification, downloader hash checks with temporary
  archives/`httptest`, helper nftables rule generation/binary validation, settings
  validation/autostart rollback, subscription HTTP behavior with `httptest`,
  profile/log/history services with fake bindings, and storage/logger tests.
- **Local process supervisor tests:** spawn harmless `/bin/sh` commands on Unix to
  verify line capture, exit events, cancellation, and stop behavior. These are not
  VPN connectivity tests.
- **Privilege tests:** validate rule text and path/IP checks without running root,
  nftables, or pkexec.

Not covered by the automated environment:

- real TUN interface creation or packet flow;
- real VPN handshake/traffic against live servers;
- real `pkexec`/`sudo`/polkit interaction, nftables kernel enforcement, or DNS
  restoration on a desktop;
- Windows GUI/runtime, WebView2, installer execution, or Windows networking;
- 32-bit/ARM builds (not supported targets for v1.0.0).

Always distinguish mocked/unit behavior from real connectivity when reporting test
results. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for real-platform validation
steps.

## Packaging

### Linux (`nfpm`)

Requires a built `bin/e2ray` and fetched engines. Example `.deb`:

```bash
GIT_COMMITTER_NAME="e2ray" GIT_COMMITTER_EMAIL="dev@example.com" GOARCH=amd64 \
  wails3 tool package -name e2ray -format deb \
  -config ./build/linux/nfpm/nfpm.yaml -out ./bin
```

Similarly `-format rpm` and `-format archlinux`. `build/linux/nfpm/nfpm.yaml`
installs `bin/e2ray` to `/usr/local/bin/e2ray`, desktop/icon assets, engine
binaries/manifest under `/usr/local/share/e2ray/engines`, and depends on
`libgtk-3-0`, `libwebkit2gtk-4.1-0`, `openvpn`, and `openconnect` (with
distro-specific overrides).

### AppImage

`wails3 generate appimage` runs `build/linux/appimage/build.sh`, which copies the
fetched Linux engine directory and manifest into the AppDir under
`usr/share/e2ray/engines` and fails if they are missing.

### Windows installer

`build/windows/nsis/project.nsi` includes `engines\bin\windows-amd64\*.*` and
`engines\manifest.json` under `$INSTDIR\engines`. Build with Wails/NSIS
(`makensis` required):

```powershell
wails3 generate webview2bootstrapper -dir build/windows/nsis
Push-Location build/windows/nsis
makensis "-DARG_WAILS_AMD64_BINARY=$PWD\..\..\..\bin\e2ray.exe" project.nsi
Pop-Location
```

The step above downloads the WebView2 bootstrapper referenced by the NSIS
script. The release workflow also produces a portable zip that places `engines\`
beside `e2ray.exe`.

## Reproducibility notes

- Pin engine versions/URLs/hashes only in `engines/manifest.json`; do not fetch
  floating latest versions during build.
- Keep `frontend/bindings` in sync with Go service changes by regenerating Wails
  bindings when signatures change.
- Clean ignored build outputs before rebuilding if you change embedded assets:
  `frontend/dist`, `engines/bin`, `bin`, `.wails`, `.task`.
