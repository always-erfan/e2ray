package services

import (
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

func (w *wailsBinding) WindowShow() {
	if win := w.app.Window.Current(); win != nil {
		win.Show()
		win.Focus()
	}
}

func (w *wailsBinding) WindowHide() {
	if win := w.app.Window.Current(); win != nil {
		win.Hide()
	}
}

func (w *wailsBinding) Quit() {
	w.app.Quit()
}

func newWailsBinding() appBinding {
	app := application.Get()
	if app == nil {
		return nil
	}
	return &wailsBinding{app: app}
}
