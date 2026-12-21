package logger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedaction(t *testing.T) {
	l, err := New(t.TempDir(), "debug")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.RegisterSecret("super-secret-password")
	cases := []struct{ in, wantAbsent string }{
		{"connecting with super-secret-password", "super-secret-password"},
		{"password=hunter2", "hunter2"},
		{"Authorization: Bearer abc.def.ghi", "abc.def.ghi"},
		{"token: 123456", "123456"},
		{"private_key=ABCDEF", "ABCDEF"},
		{"happ://crypt3/AbCdEf123==", "AbCdEf123=="},
	}
	for _, c := range cases {
		got := l.Redact(c.in)
		if strings.Contains(got, c.wantAbsent) {
			t.Errorf("Redact(%q) = %q still contains %q", c.in, got, c.wantAbsent)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Errorf("Redact(%q) = %q has no marker", c.in, got)
		}
	}
}

func TestLevelsAndSubscription(t *testing.T) {
	l, err := New("", "info")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch, unsub := l.Subscribe(8)
	defer unsub()
	l.Debug("test", "hidden")
	l.Info("test", "visible %s", "message")
	select {
	case entry := <-ch:
		if entry.Message != "visible message" || entry.Level != "info" {
			t.Fatalf("unexpected entry: %+v", entry)
		}
	case <-time.After(time.Second):
		t.Fatal("no log entry received")
	}
	if entries := l.Entries("debug", "", "", 0); len(entries) != 0 {
		t.Fatalf("debug entry was persisted at info level: %+v", entries)
	}
	l.SetLevel("debug")
	l.Debug("test", "now visible")
	entries := l.Entries("debug", "", "now", 10)
	if len(entries) != 1 || !strings.Contains(entries[0].Message, "now visible") {
		t.Fatalf("unexpected debug entries: %+v", entries)
	}
	if err := l.Clear(); err != nil {
		t.Fatal(err)
	}
	if entries := l.Entries("", "", "", 0); len(entries) != 0 {
		t.Fatalf("Clear left entries: %+v", entries)
	}
}

func TestFilePersistenceAndExport(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir, "debug")
	if err != nil {
		t.Fatal(err)
	}
	l.Info("test", "persisted line")
	path := filepath.Join(t.TempDir(), "export.log")
	if err := l.Export(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "persisted line") {
		t.Fatalf("export missing log line: %s", data)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	fileData, err := os.ReadFile(l.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fileData), "persisted line") {
		t.Fatalf("log file missing line: %s", fileData)
	}
}
