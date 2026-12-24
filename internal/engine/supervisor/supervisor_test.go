//go:build !windows

package supervisor

import (
	"context"
	"testing"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
)

func collectLines(t *testing.T, s *Session, timeout time.Duration, want ...string) {
	t.Helper()
	remaining := make(map[string]int, len(want))
	for _, text := range want {
		remaining[text]++
	}
	deadline := time.After(timeout)
	for len(remaining) > 0 {
		select {
		case line := <-s.Lines():
			if remaining[line.Text] > 0 {
				remaining[line.Text]--
				if remaining[line.Text] == 0 {
					delete(remaining, line.Text)
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for lines %q; missing %v", want, remaining)
		}
	}
}

func TestSessionLifecycleCaptureAndStop(t *testing.T) {
	s, err := Start(context.Background(), []engine.ProcessSpec{{
		Name: "echo", Binary: "/bin/sh", Args: []string{"-c", "echo stdout-line; echo stderr-line >&2; sleep 30"},
	}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop(time.Second)
	if !s.Alive() {
		t.Fatal("session should be alive")
	}
	if names := s.ProcessNames(); len(names) != 1 || names[0] != "echo" {
		t.Fatalf("process names = %v", names)
	}
	// stdout and stderr are read by independent goroutines, so there is no
	// cross-stream ordering guarantee. Wait for both lines without assuming
	// which pipe is delivered first.
	collectLines(t, s, 3*time.Second, "stdout-line", "stderr-line")
	select {
	case <-s.Events():
	default:
	}
	start := time.Now()
	s.Stop(2 * time.Second)
	if elapsed := time.Since(start); elapsed > 7*time.Second {
		t.Fatalf("Stop took %s", elapsed)
	}
	if s.Alive() {
		t.Fatal("session still alive after Stop")
	}
	if _, _, _, exited := s.ExitInfo(); !exited {
		t.Fatal("exit info missing after Stop")
	}
}

func TestSessionInputAndExitEvents(t *testing.T) {
	s, err := Start(context.Background(), []engine.ProcessSpec{{
		Name: "input", Binary: "/bin/sh", Args: []string{"-c", "read line; echo got:$line; exit 7"},
	}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop(time.Second)
	if err := s.Input("input", "hello\n"); err != nil {
		t.Fatal(err)
	}
	collectLines(t, s, 3*time.Second, "got:hello")
	if err := s.Input("missing", "x\n"); err == nil {
		t.Fatal("input to unknown process accepted")
	}
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-s.Events():
			if ev.Type == "exit" {
				if ev.Name != "input" || ev.Code != 7 {
					t.Fatalf("exit event = %+v", ev)
				}
				return
			}
		case <-deadline:
			t.Fatal("timed out waiting for exit event")
		}
	}
}

func TestSessionContextCancelStopsProcesses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s, err := Start(ctx, []engine.ProcessSpec{{
		Name: "sleeper", Binary: "/bin/sh", Args: []string{"-c", "sleep 30"},
	}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	deadline := time.After(7 * time.Second)
	for s.Alive() {
		select {
		case <-deadline:
			s.Stop(time.Second)
			t.Fatal("context cancellation did not stop the session")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestStartFailureCleansUpStartedProcesses(t *testing.T) {
	s, err := Start(context.Background(), []engine.ProcessSpec{
		{Name: "first", Binary: "/bin/sh", Args: []string{"-c", "sleep 30"}},
		{Name: "missing", Binary: "/nonexistent/e2ray-engine"},
	}, Options{})
	if err == nil {
		s.Stop(time.Second)
		t.Fatal("expected start failure")
	}
	if s != nil {
		t.Fatal("session returned alongside error")
	}
}

func TestBuiltinUnknownKindFails(t *testing.T) {
	if _, err := Start(context.Background(), []engine.ProcessSpec{{
		Name: "builtin", Builtin: &engine.BuiltinSpec{Kind: "unsupported"},
	}}, Options{}); err == nil {
		t.Fatal("unsupported builtin kind accepted")
	}
}
