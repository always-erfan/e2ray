package supervisor

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/privilege"
)

func needsHelper() bool { return privilege.NeedsElevation() }

type localProcess struct {
	spec     engine.ProcessSpec
	emitLine func(name, stream, text string)
	onExit   func(name string, code int, errMsg string)
	mu       sync.Mutex
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	done     chan struct{}
	exitCode int
	exitErr  string
}

func newLocalProcess(spec engine.ProcessSpec, emitLine func(string, string, string), onExit func(string, int, string)) *localProcess {
	return &localProcess{spec: spec, emitLine: emitLine, onExit: onExit, done: make(chan struct{})}
}

func (p *localProcess) Start() error {
	cmd := exec.Command(p.spec.Binary, p.spec.Args...)
	cmd.Dir = p.spec.Dir
	cmd.Env = append(os.Environ(), p.spec.Env...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	setProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	p.mu.Lock()
	p.cmd = cmd
	p.stdin = stdin
	p.mu.Unlock()

	var wg sync.WaitGroup
	scan := func(r io.Reader, stream string) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			p.emitLine(p.spec.Name, stream, sc.Text())
		}
	}
	wg.Add(2)
	go scan(stdout, "stdout")
	go scan(stderr, "stderr")
	go func() {
		err := cmd.Wait()
		wg.Wait()
		code := 0
		errMsg := ""
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = 1
			}
			errMsg = shortErr(err)
		}
		p.mu.Lock()
		p.exitCode = code
		p.exitErr = errMsg
		p.mu.Unlock()
		p.onExit(p.spec.Name, code, errMsg)
		close(p.done)
	}()
	return nil
}

func (p *localProcess) Write(text string) error {
	p.mu.Lock()
	w := p.stdin
	p.mu.Unlock()
	if w == nil {
		return fmt.Errorf("process %s has no stdin", p.spec.Name)
	}
	_, err := io.WriteString(w, text)
	return err
}

func (p *localProcess) Stop(grace time.Duration) {
	select {
	case <-p.done:
		return
	default:
	}
	if err := terminateProcess(p.cmd); err != nil {
		p.ForceKill()
		return
	}
	select {
	case <-p.done:
		return
	case <-time.After(grace):
	}
	p.ForceKill()
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

func (p *localProcess) ForceKill() {
	_ = killProcessGroup(p.cmd)
}

func (p *localProcess) Done() <-chan struct{} { return p.done }
func (p *localProcess) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitCode
}
func (p *localProcess) ExitError() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitErr
}
