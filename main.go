package main

import (
	"embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/logger"
	"github.com/always-erfan/e2ray/internal/manager"
	"github.com/always-erfan/e2ray/internal/privilege"
	"github.com/always-erfan/e2ray/internal/services"
	"github.com/always-erfan/e2ray/internal/storage"
)

//go:embed all:frontend/dist
var assets embed.FS

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--helper":
			if err := privilege.RunHelper(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "--helper-cleanup":
			if err := privilege.RunCleanup(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "--version", "-v":
			fmt.Printf("e2ray %s (%s, %s, %s/%s)\n", version, commit, date, runtime.GOOS, runtime.GOARCH)
			return
		case "--help", "-h":
			printHelp()
			return
		}
	}

	dir, err := resolveDataDir()
	if err != nil {
		log.Fatalf("e2ray: %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("e2ray: create data directory: %v", err)
	}
	appLog, err := logger.New(filepath.Join(dir, "logs"), "info")
	if err != nil {
		log.Fatalf("e2ray: initialize logger: %v", err)
	}
	vault := credentials.NewVault(dir)
	store, err := storage.Open(filepath.Join(dir, "e2ray.db"), vault)
	if err != nil {
		log.Fatalf("e2ray: open database: %v", err)
	}
	resolver := engine.NewResolver(dir)
	mgr := manager.New(store, vault, appLog, resolver, dir)
	core := &services.Core{
		Store: store, Vault: vault, Log: appLog, Resolver: resolver, Manager: mgr,
		DataDir: dir, Build: services.BuildInfo{Version: version, Commit: commit, Date: date},
	}
	appSvc := services.NewAppService(core)
	profileSvc := services.NewProfileService(core)
	subSvc := services.NewSubscriptionService(core)
	connSvc := services.NewConnectionService(core)
	logSvc := services.NewLogService(core)
	engineSvc := services.NewEngineService(core)

	app := application.New(application.Options{
		Name:        "e2ray",
		Description: "Universal VPN client for V2Ray, Xray, OpenVPN, OpenConnect, WireGuard, SSH and Happ-compatible subscriptions",
		Services: []application.Service{
			application.NewService(appSvc),
			application.NewService(profileSvc),
			application.NewService(subSvc),
			application.NewService(connSvc),
			application.NewService(logSvc),
			application.NewService(engineSvc),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Linux: application.LinuxOptions{
			ProgramName:   "e2ray",
			ApplicationID: "io.github.alwayserfan.e2ray",
		},
	})
	_ = app

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "e2ray",
		Width:            1200,
		Height:           780,
		MinWidth:         960,
		MinHeight:        620,
		BackgroundColour: application.NewRGB(11, 14, 24),
		URL:              "/",
	})

	if err := app.Run(); err != nil {
		appLog.Error("app", "application exited with error: %v", err)
		fmt.Fprintln(os.Stderr, err)
		// Ensure services shut down if Wails returned before the hooks ran.
		_ = appSvc.ServiceShutdown()
		os.Exit(1)
	}
}

func resolveDataDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("E2RAY_DATA_DIR")); env != "" {
		return env, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("determine config directory: %w", err)
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "e2ray"), nil
}

func printHelp() {
	fmt.Printf(`e2ray %s - universal VPN client

Usage:
  e2ray                 Start the desktop application
  e2ray --helper        Internal privileged helper (launched via pkexec/sudo)
  e2ray --helper-cleanup  Internal one-shot stale state cleanup
  e2ray --version       Print version
  e2ray --help          Print this help

Environment:
  E2RAY_DATA_DIR        Override the application data directory
  E2RAY_ENGINES_DIR     Add a directory that is searched for engine binaries before bundled paths

Supported configuration formats:
  VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, WireGuard, Hysteria2, TUIC, SSH,
  OpenVPN (.ovpn), OpenConnect XML/key=value, sing-box JSON, Xray JSON, Clash YAML,
  base64 subscriptions, Happ links, NPV Tunnel and NetMod files.
`, version)
}
