package services

import (
	"fmt"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// wailsBinding adapts the Wails application to the narrow interface used by
// services. Keeping this adapter small makes services testable without a GUI.
type wailsBinding struct {
	app *application.App
}

func (w *wailsBinding) Emit(name string, data ...any) {
	w.app.Event.Emit(name, data...)
}

func (w *wailsBinding) DialogOpenFile(title string) (string, error) {
	if title == "" {
		title = "Open configuration"
	}
	dlg := w.app.Dialog.OpenFile()
	dlg.SetTitle(title)
	dlg.AddFilter("VPN and proxy configurations", "*.json;*.yaml;*.yml;*.ovpn;*.conf;*.txt;*.wg;*.ini;*.xml;*.npv;*.netmod")
	dlg.AddFilter("All files", "*")
	return dlg.PromptForSingleSelection()
}

func (w *wailsBinding) DialogSaveFile(title, defaultName string) (string, error) {
	if title == "" {
		title = "Save file"
	}
	dlg := w.app.Dialog.SaveFileWithOptions(&application.SaveFileDialogOptions{
		Title:                title,
		Filename:             defaultName,
		CanCreateDirectories: true,
	})
	return dlg.PromptForSingleSelection()
}

func (w *wailsBinding) mainWindow() application.Window {
	if win, ok := w.app.Window.GetByName("main"); ok {
		return win
	}
	return w.app.Window.Current()
}

func (w *wailsBinding) WindowShow() {
	if win := w.mainWindow(); win != nil {
		win.Show()
		win.Focus()
	}
}

func (w *wailsBinding) WindowHide() {
	if win := w.mainWindow(); win != nil {
		win.Hide()
	}
}

func (w *wailsBinding) Quit() {
	w.app.Quit()
}

func (w *wailsBinding) SetAutostart(enabled bool) error {
	if w.app == nil || w.app.Autostart == nil {
		return fmt.Errorf("autostart manager is unavailable")
	}
	if enabled {
		return w.app.Autostart.Enable()
	}
	return w.app.Autostart.Disable()
}

func newWailsBinding() appBinding {
	app := application.Get()
	if app == nil {
		return nil
	}
	return &wailsBinding{app: app}
}
