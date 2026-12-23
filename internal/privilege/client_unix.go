//go:build !windows

package privilege

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// HelperClient is the application-side connection to the privileged helper.
type HelperClient struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	messages chan Message
	done     chan struct{}
	mu       sync.Mutex
	closed   bool
}

// StartHelper launches the privileged helper. On Linux this uses pkexec (or
// passwordless sudo as a fallback). On other platforms the OS-specific file
// overrides this function.
func StartHelper() (*HelperClient, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate e2ray executable: %w", err)
	}
	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.Command(exe, "--helper")
	} else if path, err := exec.LookPath("pkexec"); err == nil {
		cmd = exec.Command(path, exe, "--helper")
	} else if path, err := exec.LookPath("sudo"); err == nil {
		// Only non-interactive sudo is attempted; a password prompt would be
		// invisible to the GUI.
		check := exec.Command(path, "-n", "true")
		if check.Run() == nil {
			cmd = exec.Command(path, "-n", exe, "--helper")
		}
	}
	if cmd == nil {
		return nil, fmt.Errorf("no privilege elevation tool found: install polkit (pkexec) or configure passwordless sudo")
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start privileged helper: %w", err)
	}
	c := &HelperClient{
		cmd: cmd, stdin: stdin, stdout: stdout,
		messages: make(chan Message, 256), done: make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func (c *HelperClient) readLoop() {
	defer close(c.done)
	defer close(c.messages)
	scanner := bufio.NewScanner(c.stdout)
	scanner.Buffer(make([]byte, 64*1024), 2<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var m Message
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			// Non-protocol output is treated as a plain log line so helper
			// diagnostics are never lost.
			c.messages <- Message{Type: "line", Name: "helper", Stream: "stderr", Text: line}
			continue
		}
		c.messages <- m
	}
}

// Messages returns the ordered helper message stream.
func (c *HelperClient) Messages() <-chan Message { return c.messages }

// Send writes a command to the helper.
func (c *HelperClient) Send(cmd Command) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return fmt.Errorf("helper is closed")
	}
	data, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	_, err = c.stdin.Write(append(data, '\n'))
	return err
}

// Close closes the helper connection, which triggers cleanup in the helper.
func (c *HelperClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	_ = c.stdin.Close()
	return nil
}

// Wait waits for the helper process to exit.
func (c *HelperClient) Wait() error {
	return c.cmd.Wait()
}

// ForceKill kills the helper process if graceful shutdown failed.
func (c *HelperClient) ForceKill() {
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
}
