package supervisor

import (
	"fmt"
	"sync"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/privilege"
)

type helperProcess struct {
	spec     engine.ProcessSpec
	opts     Options
	emitLine func(name, stream, text string)
	onExit   func(name string, code int, errMsg string)
	client   *privilege.HelperClient
	done     chan struct{}
	ready    chan error

	mu       sync.Mutex
	exitCode int
	exitErr  string
	exitSet  bool
}

func newHelperProcess(spec engine.ProcessSpec, opts Options, emitLine func(string, string, string), onExit func(string, int, string)) *helperProcess {
	return &helperProcess{
		spec: spec, opts: opts, emitLine: emitLine, onExit: onExit,
		done: make(chan struct{}), ready: make(chan error, 1),
	}
}

func (p *helperProcess) signalReady(err error) {
	select {
	case p.ready <- err:
	default:
	}
}

func (p *helperProcess) Start() error {
	client, err := privilege.StartHelper()
	if err != nil {
		return err
	}
	p.client = client
	cmd := privilege.Command{
		Type:               "start",
		ID:                 p.opts.ID,
		Name:               p.spec.Name,
		Binary:             p.spec.Binary,
		Args:               p.spec.Args,
		Env:                p.spec.Env,
		Dir:                p.spec.Dir,
		TUNName:            p.opts.TUNName,
		KillSwitch:         p.opts.KillSwitch,
		IPv6LeakProtection: p.opts.IPv6LeakProtection,
		DNS:                p.opts.DNS,
		ServerIPs:          p.opts.ServerIPs,
	}
	if err := client.Send(cmd); err != nil {
		client.Close()
		client.ForceKill()
		return fmt.Errorf("request privileged start: %w", err)
	}
	go p.readLoop()
	select {
	case err := <-p.ready:
		if err != nil {
			client.Close()
			client.ForceKill()
			return err
		}
		return nil
	case <-time.After(120 * time.Second):
		client.Close()
		client.ForceKill()
		return fmt.Errorf("timed out waiting for privileged helper (authorization may have been dismissed)")
	}
}

func (p *helperProcess) readLoop() {
	exited := false
	for msg := range p.client.Messages() {
		switch msg.Type {
		case "started":
			p.signalReady(nil)
		case "line":
			name := msg.Name
			if name == "" {
				name = p.spec.Name
			}
			stream := msg.Stream
			if stream == "" {
				stream = "stdout"
			}
			p.emitLine(name, stream, msg.Text)
		case "log":
			p.emitLine("helper", "stdout", msg.Text)
		case "error":
			if !exited {
				p.signalReady(fmt.Errorf("privileged helper: %s", msg.Error))
			}
			p.emitLine("helper", "stderr", msg.Error)
		case "exit":
			exited = true
			p.mu.Lock()
			p.exitCode = msg.Code
			p.exitErr = msg.Error
			p.exitSet = true
			p.mu.Unlock()
			p.onExit(p.spec.Name, msg.Code, msg.Error)
			close(p.done)
		}
	}
	err := p.client.Wait()
	p.mu.Lock()
	set := p.exitSet
	if !set {
		p.exitCode = 1
		if err != nil {
			p.exitErr = err.Error()
		} else {
			p.exitErr = "privileged helper exited unexpectedly"
		}
	}
	code := p.exitCode
	errMsg := p.exitErr
	p.mu.Unlock()
	p.signalReady(fmt.Errorf("privileged helper exited before starting the engine"))
	if !set {
		p.mu.Lock()
		p.exitSet = true
		p.mu.Unlock()
		p.onExit(p.spec.Name, code, errMsg)
		close(p.done)
	}
}

func (p *helperProcess) Write(text string) error {
	if p.client == nil {
		return fmt.Errorf("helper is not running")
	}
	return p.client.Send(privilege.Command{Type: "stdin", Data: text})
}

func (p *helperProcess) Stop(grace time.Duration) {
	select {
	case <-p.done:
		return
	default:
	}
	if p.client == nil {
		return
	}
	_ = p.client.Send(privilege.Command{Type: "stop", Name: p.spec.Name})
	select {
	case <-p.done:
		return
	case <-time.After(grace):
	}
	_ = p.client.Close()
	select {
	case <-p.done:
		return
	case <-time.After(3 * time.Second):
	}
	p.client.ForceKill()
}

func (p *helperProcess) ForceKill() {
	if p.client != nil {
		_ = p.client.Close()
		p.client.ForceKill()
	}
}

func (p *helperProcess) Done() <-chan struct{} { return p.done }

func (p *helperProcess) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitCode
}

func (p *helperProcess) ExitError() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitErr
}
