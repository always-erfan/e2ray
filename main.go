package main

import (
	"embed"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/logger"
	"github.com/always-erfan/e2ray/internal/manager"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/privilege"
	"github.com/always-erfan/e2ray/internal/services"
	"github.com/always-erfan/e2ray/internal/storage"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var trayIcon []byte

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

	// Read the persisted window preferences before the window is created so
	// Start minimized is honored without flashing the UI.
	startSettings, serr := store.GetSettings()
	if serr != nil {
		appLog.Warn("settings", "load settings at startup: %v", serr)
		startSettings = model.DefaultSettings()
	}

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

	win := app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:             "main",
		Title:            "e2ray",
		Width:            1200,
		Height:           780,
		MinWidth:         960,
		MinHeight:        620,
		BackgroundColour: application.NewRGB(11, 14, 24),
		URL:              "/",
		Hidden:           startSettings.StartMinimized,
	})

	showWindow := func() {
		win.Show()
		win.Focus()
	}

	var quitApproved atomic.Bool
	var prompting atomic.Bool

	requestQuit := func() {
		settings, err := store.GetSettings()
		if err != nil {
			settings = model.DefaultSettings()
		}
		active := connectionActive(mgr.Status().State)
		if !active || !settings.ConfirmQuit {
			quitApproved.Store(true)
			app.Quit()
			return
		}
		if !prompting.CompareAndSwap(false, true) {
			return
		}
		dlg := app.Dialog.Question()
		dlg.SetTitle("Quit e2ray while connected?")
		dlg.SetMessage("Quitting disconnects the active VPN session and restores the system network configuration.")
		quitBtn := dlg.AddButton("Disconnect & Quit")
		cancelBtn := dlg.AddButton("Cancel")
		dlg.SetDefaultButton(cancelBtn)
		dlg.SetCancelButton(cancelBtn)
		quitBtn.OnClick(func() {
			prompting.Store(false)
			quitApproved.Store(true)
			app.Quit()
		})
		cancelBtn.OnClick(func() { prompting.Store(false) })
		dlg.Show()
		// Closing the native dialog with the window manager does not invoke a
		// button callback; release the guard after a bounded interval.
		time.AfterFunc(2*time.Minute, func() { prompting.Store(false) })
	}

	tray := app.SystemTray.New()
	tray.SetIcon(trayIcon)
	tray.SetTooltip("e2ray VPN")
	trayMenu := application.NewMenu()
	trayMenu.Add("Show e2ray").OnClick(func(*application.Context) { showWindow() })
	trayMenu.AddSeparator()
	trayMenu.Add("Quit e2ray").OnClick(func(*application.Context) { requestQuit() })
	tray.SetMenu(trayMenu)
	tray.OnClick(showWindow)

	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if quitApproved.Load() {
			return
		}
		settings, err := store.GetSettings()
		if err != nil {
			settings = model.DefaultSettings()
		}
		if settings.CloseToTray {
			e.Cancel()
			win.Hide()
			return
		}
		if connectionActive(mgr.Status().State) && settings.ConfirmQuit {
			e.Cancel()
			requestQuit()
		}
	})

	if err := app.Run(); err != nil {
		appLog.Error("app", "application exited with error: %v", err)
		fmt.Fprintln(os.Stderr, err)
		// Ensure services shut down if Wails returned before the hooks ran.
		_ = appSvc.ServiceShutdown()
		os.Exit(1)
	}
}

// connectionActive reports whether a session is establishing, connected or
// tearing down. A failed or disconnected state does not block quitting.
func connectionActive(state model.ConnectionState) bool {
	switch state {
	case model.StatePreparing, model.StateAuthenticating, model.StateConnecting,
		model.StateConnected, model.StateReconnecting, model.StateDisconnecting:
		return true
	}
	return false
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
