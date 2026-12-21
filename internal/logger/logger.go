// Package logger provides a bounded, redacting, structured application log
// with optional file persistence. It is safe for concurrent use.
package logger

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
)

const maxEntries = 5000

// Logger stores recent log entries and writes them to disk.
type Logger struct {
	mu       sync.RWMutex
	entries  []model.LogEntry
	nextID   int64
	subs     map[int]chan model.LogEntry
	nextSub  int
	file     *os.File
	filePath string
	minLevel string
	redact   map[string]struct{}
	patterns []*regexp.Regexp
}

var levelRank = map[string]int{"debug": 10, "info": 20, "warn": 30, "error": 40}

// New creates a logger. When dir is non-empty a log file is opened there.
func New(dir, minLevel string) (*Logger, error) {
	l := &Logger{
		subs:     make(map[int]chan model.LogEntry),
		minLevel: strings.ToLower(minLevel),
		redact:   make(map[string]struct{}),
		patterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)(password|passwd|secret|token|private[_ -]?key)\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`),
			regexp.MustCompile(`(?i)authorization\s*[:=]\s*(?:bearer\s+)?[^\s,;]+`),
			regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/-]+=*`),
			regexp.MustCompile(`(?i)happ://crypt[0-9]*/[A-Za-z0-9+/=_-]+`),
		},
	}
	if l.minLevel == "" {
		l.minLevel = "info"
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create log directory: %w", err)
		}
		l.filePath = filepath.Join(dir, "e2ray.log")
		f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open log file: %w", err)
		}
		l.file = f
	}
	return l, nil
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, ch := range l.subs {
		close(ch)
		delete(l.subs, id)
	}
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

// SetLevel changes the minimum persisted level.
func (l *Logger) SetLevel(level string) {
	l.mu.Lock()
	l.minLevel = strings.ToLower(level)
	l.mu.Unlock()
}

// RegisterSecret adds a value that must never appear in logs.
func (l *Logger) RegisterSecret(value string) {
	if len(value) < 3 {
		return
	}
	l.mu.Lock()
	l.redact[value] = struct{}{}
	l.mu.Unlock()
}

// ForgetSecret removes a value from the redaction set.
func (l *Logger) ForgetSecret(value string) {
	l.mu.Lock()
	delete(l.redact, value)
	l.mu.Unlock()
}

// Redact masks known secrets and credential-looking assignments.
func (l *Logger) Redact(s string) string {
	l.mu.RLock()
	secrets := make([]string, 0, len(l.redact))
	for v := range l.redact {
		secrets = append(secrets, v)
	}
	patterns := l.patterns
	l.mu.RUnlock()
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, v := range secrets {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	for _, p := range patterns {
		s = p.ReplaceAllString(s, "[redacted]")
	}
	return s
}

// Subscribe returns a channel of future entries and an unsubscribe function.
func (l *Logger) Subscribe(buffer int) (<-chan model.LogEntry, func()) {
	if buffer <= 0 {
		buffer = 128
	}
	ch := make(chan model.LogEntry, buffer)
	l.mu.Lock()
	id := l.nextSub
	l.nextSub++
	l.subs[id] = ch
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		if c, ok := l.subs[id]; ok {
			delete(l.subs, id)
			close(c)
		}
		l.mu.Unlock()
	}
}

// Log records one entry.
func (l *Logger) Log(level, source, message string, fields map[string]string) {
	level = strings.ToLower(level)
	l.mu.RLock()
	min := l.minLevel
	l.mu.RUnlock()
	if levelRank[level] < levelRank[min] {
		return
	}
	entry := model.LogEntry{
		Time:    time.Now(),
		Level:   level,
		Source:  source,
		Message: l.Redact(message),
		Fields:  map[string]string{},
	}
	for k, v := range fields {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "pass") || strings.Contains(lk, "secret") ||
			strings.Contains(lk, "token") || strings.Contains(lk, "key") {
			entry.Fields[k] = "[redacted]"
			continue
		}
		entry.Fields[k] = l.Redact(v)
	}
	l.mu.Lock()
	l.nextID++
	entry.ID = l.nextID
	l.entries = append(l.entries, entry)
	if len(l.entries) > maxEntries {
		copy(l.entries, l.entries[len(l.entries)-maxEntries:])
		l.entries = l.entries[:maxEntries]
	}
	if l.file != nil {
		line, _ := json.Marshal(entry)
		_, _ = l.file.Write(append(line, '\n'))
	}
	for _, ch := range l.subs {
		select {
		case ch <- entry:
		default:
		}
	}
	l.mu.Unlock()
}

// Debug logs a debug message.
func (l *Logger) Debug(source, format string, args ...any) {
	l.Log("debug", source, fmt.Sprintf(format, args...), nil)
}

// Info logs an informational message.
func (l *Logger) Info(source, format string, args ...any) {
	l.Log("info", source, fmt.Sprintf(format, args...), nil)
}

// Warn logs a warning.
func (l *Logger) Warn(source, format string, args ...any) {
	l.Log("warn", source, fmt.Sprintf(format, args...), nil)
}

// Error logs an error.
func (l *Logger) Error(source, format string, args ...any) {
	l.Log("error", source, fmt.Sprintf(format, args...), nil)
}

// WithFields logs with structured fields.
func (l *Logger) WithFields(level, source, message string, fields map[string]string) {
	l.Log(level, source, message, fields)
}

// Entries returns a copy of the buffered entries, optionally filtered.
func (l *Logger) Entries(level, source, search string, limit int) []model.LogEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]model.LogEntry, 0, len(l.entries))
	needle := strings.ToLower(search)
	for _, e := range l.entries {
		if level != "" && level != "all" && e.Level != level {
			continue
		}
		if source != "" && source != "all" && e.Source != source {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(e.Message), needle) &&
			!strings.Contains(strings.ToLower(e.Source), needle) {
			continue
		}
		out = append(out, e)
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}

// Clear removes buffered entries. The on-disk log is truncated as well.
func (l *Logger) Clear() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = nil
	if l.file != nil {
		if err := l.file.Truncate(0); err != nil {
			return err
		}
		_, err := l.file.Seek(0, 0)
		return err
	}
	return nil
}

// Export writes all entries as newline-delimited JSON.
func (l *Logger) Export(path string) error {
	l.mu.RLock()
	entries := append([]model.LogEntry(nil), l.entries...)
	l.mu.RUnlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, e := range entries {
		line, _ := json.Marshal(e)
		if _, err := w.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	return w.Flush()
}

// FilePath returns the on-disk log path.
func (l *Logger) FilePath() string { return l.filePath }
