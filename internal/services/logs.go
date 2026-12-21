package services

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
)

// LogService exposes redacted application logs.
type LogService struct {
	core *Core
}

// NewLogService creates the service.
func NewLogService(core *Core) *LogService { return &LogService{core: core} }

// Query returns log entries filtered by level, source and substring.
func (s *LogService) Query(level, source, search string, limit int) []model.LogEntry {
	entries := s.core.Log.Entries(level, source, search, limit)
	if entries == nil {
		entries = []model.LogEntry{}
	}
	return entries
}

// Clear clears the in-memory log buffer.
func (s *LogService) Clear() error {
	if err := s.core.Log.Clear(); err != nil {
		return err
	}
	s.core.emit("logs:cleared", true)
	return nil
}

// FilePath returns the persisted log file path.
func (s *LogService) FilePath() string { return s.core.Log.FilePath() }

// Export writes the current log buffer to a file under the data directory and
// returns the path.
func (s *LogService) Export() (string, error) {
	dir := filepath.Join(s.core.DataDir, "exports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create export directory: %w", err)
	}
	path := filepath.Join(dir, "e2ray-logs-"+time.Now().UTC().Format("20060102-150405")+".log")
	if err := s.core.Log.Export(path); err != nil {
		return "", err
	}
	s.core.Log.Info("logs", "exported logs to %s", path)
	return path, nil
}

// ExportDialog opens a save dialog and exports the logs to the chosen path.
func (s *LogService) ExportDialog() (string, error) {
	if s.core.app == nil {
		return "", fmt.Errorf("save dialog is unavailable")
	}
	path, err := s.core.app.DialogSaveFile("Export e2ray logs", "e2ray-logs.log")
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", fmt.Errorf("export cancelled")
	}
	if err := s.core.Log.Export(path); err != nil {
		return "", err
	}
	s.core.Log.Info("logs", "exported logs to %s", path)
	return path, nil
}
