// Package supervisor owns engine child processes, the privileged helper
// connection and built-in in-process tunnels. It provides ordered start/stop,
// line capture, exit reporting and reliable process-group cleanup.
package supervisor

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
)

// Line is one line of output from a managed component.
type Line struct {
	Name   string    `json:"name"`
	Stream string    `json:"stream"`
	Text   string    `json:"text"`
	Time   time.Time `json:"time"`
}

// Event reports lifecycle changes.
type Event struct {
	Type  string `json:"type"` // started, exit, error, log
	Name  string `json:"name,omitempty"`
	Code  int    `json:"code,omitempty"`
	Error string `json:"error,omitempty"`
	Level string `json:"level,omitempty"`
	Text  string `json:"text,omitempty"`
}

type process interface {
	Start() error
	Write(text string) error
	Stop(grace time.Duration)
	ForceKill()
	Done() <-chan struct{}
	ExitCode() int
	ExitError() string
}

// Options configures a supervised session.
type Options struct {
	ID                 string
	KillSwitch         bool
	IPv6LeakProtection bool
	DNS                []string
	TUNName            string
	ServerIPs          []string
}

// Session is a running set of engine processes.
type Session struct {
	opts   Options
	mu     sync.Mutex
	procs  []namedProcess
	lines  chan Line
	events chan Event
	closed bool
	wg     sync.WaitGroup
}

type namedProcess struct {
	name    string
	spec    engine.ProcessSpec
	proc    process
	started bool
}

// Start launches all processes in order. If any process fails to start, the
// already-started components are stopped and an error is returned.
func Start(ctx context.Context, specs []engine.ProcessSpec, opts Options) (*Session, error) {
	s := &Session{
		opts:   opts,
		lines:  make(chan Line, 1024),
		events: make(chan Event, 256),
	}
	for _, spec := range specs {
		p, err := s.newProcess(spec)
		if err != nil {
			s.Stop(5 * time.Second)
			return nil, fmt.Errorf("create %s process: %w", spec.Name, err)
		}
		np := namedProcess{name: spec.Name, spec: spec, proc: p}
		if err := p.Start(); err != nil {
			s.mu.Lock()
			s.procs = append(s.procs, np)
			s.mu.Unlock()
			s.Stop(3 * time.Second)
			return nil, fmt.Errorf("start %s: %w", spec.Name, err)
		}
		np.started = true
		s.mu.Lock()
		s.procs = append(s.procs, np)
		s.mu.Unlock()
		s.emit(Event{Type: "started", Name: spec.Name})
	}
	go s.watchContext(ctx)
	return s, nil
}

func (s *Session) watchContext(ctx context.Context) {
	if ctx == nil {
		return
	}
	<-ctx.Done()
	s.Stop(5 * time.Second)
}

func (s *Session) newProcess(spec engine.ProcessSpec) (process, error) {
	emitLine := func(name, stream, text string) {
		select {
		case s.lines <- Line{Name: name, Stream: stream, Text: text, Time: time.Now()}:
		default:
			// Drop lines only when the consumer is completely stalled; the
			// logger has its own bounded buffer.
		}
	}
	onExit := func(name string, code int, errMsg string) {
		s.emit(Event{Type: "exit", Name: name, Code: code, Error: errMsg})
	}
	if spec.Builtin != nil {
		return newBuiltinProcess(spec, emitLine, onExit)
	}
	if spec.NeedsPrivilege && needsHelper() {
		return newHelperProcess(spec, s.opts, emitLine, onExit), nil
	}
	return newLocalProcess(spec, emitLine, onExit), nil
}

func (s *Session) emit(ev Event) {
	select {
	case s.events <- ev:
	default:
	}
}

// Lines returns the output stream.
func (s *Session) Lines() <-chan Line { return s.lines }

// Events returns lifecycle events.
func (s *Session) Events() <-chan Event { return s.events }

// Input writes a line to the named interactive process.
func (s *Session) Input(name, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, np := range s.procs {
		if np.started && (name == "" || np.name == name) {
			return np.proc.Write(text)
		}
	}
	return fmt.Errorf("process %q is not running", name)
}

// ProcessNames returns the names of running processes.
func (s *Session) ProcessNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, np := range s.procs {
		if np.started {
			out = append(out, np.name)
		}
	}
	return out
}

// Alive reports whether all started processes are still running.
func (s *Session) Alive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.procs) == 0 {
		return false
	}
	for _, np := range s.procs {
		if !np.started {
			return false
		}
		select {
		case <-np.proc.Done():
			return false
		default:
		}
	}
	return true
}

// ExitInfo returns the first process that has exited.
func (s *Session) ExitInfo() (string, int, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, np := range s.procs {
		select {
		case <-np.proc.Done():
			return np.name, np.proc.ExitCode(), np.proc.ExitError(), true
		default:
		}
	}
	return "", 0, "", false
}

// Stop gracefully stops all processes, escalating to forced kill after grace.
func (s *Session) Stop(grace time.Duration) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	procs := append([]namedProcess(nil), s.procs...)
	s.mu.Unlock()
	if grace <= 0 {
		grace = 5 * time.Second
	}
	var wg sync.WaitGroup
	for _, np := range procs {
		if !np.started {
			continue
		}
		wg.Add(1)
		go func(p process) {
			defer wg.Done()
			p.Stop(grace)
		}(np.proc)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(grace + 4*time.Second):
		for _, np := range procs {
			if np.started {
				np.proc.ForceKill()
			}
		}
	}
}

// CloseChannels should be called only after Stop has returned and consumers
// have drained events. It is safe to omit; channels are garbage collected.
func (s *Session) CloseChannels() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Channels are intentionally not closed to avoid racing with late exit
	// goroutines; consumers stop reading when the connection ends.
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return msg
}
