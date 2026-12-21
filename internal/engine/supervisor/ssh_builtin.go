package supervisor

import (
	"bufio"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/always-erfan/e2ray/internal/engine"
)

type sshProcess struct {
	spec     engine.ProcessSpec
	cfg      *engine.BuiltinSpec
	emitLine func(name, stream, text string)
	onExit   func(name string, code int, errMsg string)
	done     chan struct{}
	once     sync.Once

	mu       sync.Mutex
	client   *ssh.Client
	listener net.Listener
	exitCode int
	exitErr  string
	pinned   atomic.Bool
}

func newSSHProcess(spec engine.ProcessSpec, emitLine func(string, string, string), onExit func(string, int, string)) *sshProcess {
	return &sshProcess{spec: spec, cfg: spec.Builtin, emitLine: emitLine, onExit: onExit, done: make(chan struct{})}
}

func (p *sshProcess) Start() error {
	if p.cfg.Server == "" {
		return fmt.Errorf("SSH server is empty")
	}
	if p.cfg.Username == "" {
		return fmt.Errorf("SSH username is required")
	}
	auth, err := sshAuth(p.cfg)
	if err != nil {
		return err
	}
	hostname := net.JoinHostPort(p.cfg.Server, fmt.Sprintf("%d", p.cfg.Port))
	callback, err := hostKeyCallback(p.cfg.KnownHostsPath, &p.pinned)
	if err != nil {
		return err
	}
	timeout := time.Duration(p.cfg.DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", hostname)
	if err != nil {
		return fmt.Errorf("dial SSH server %s: %w", hostname, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	cc, chans, reqs, err := ssh.NewClientConn(conn, hostname, &ssh.ClientConfig{
		User:            p.cfg.Username,
		Auth:            auth,
		HostKeyCallback: callback,
		Timeout:         timeout,
	})
	if err != nil {
		conn.Close()
		return fmt.Errorf("SSH handshake with %s failed: %w", hostname, err)
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(cc, chans, reqs)
	p.mu.Lock()
	p.client = client
	p.mu.Unlock()

	if p.pinned.Load() {
		p.emitLine(p.spec.Name, "stdout", fmt.Sprintf("SSH host key for %s was not previously known and has been pinned (trust on first use) in known_hosts", hostname))
	} else {
		p.emitLine(p.spec.Name, "stdout", fmt.Sprintf("SSH host key for %s verified against known_hosts", hostname))
	}

	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p.cfg.SocksPort))
	if err != nil {
		client.Close()
		return fmt.Errorf("listen for SSH SOCKS5: %w", err)
	}
	p.mu.Lock()
	p.listener = listener
	p.mu.Unlock()
	p.emitLine(p.spec.Name, "stdout", fmt.Sprintf("SSH connected to %s as %s; authenticated SOCKS5 on 127.0.0.1:%d", hostname, p.cfg.Username, p.cfg.SocksPort))

	go p.acceptLoop(listener)
	go p.monitor(client)
	go func() {
		err := client.Wait()
		if err == nil {
			err = fmt.Errorf("SSH connection closed")
		}
		p.emitLine(p.spec.Name, "stdout", "SSH session ended: "+err.Error())
		p.finish(err)
	}()
	return nil
}

func (p *sshProcess) monitor(client *ssh.Client) {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				p.emitLine(p.spec.Name, "stderr", "SSH keepalive failed: "+err.Error())
				client.Close()
				p.finish(fmt.Errorf("SSH keepalive failed: %w", err))
				return
			}
		}
	}
}

func (p *sshProcess) finish(err error) {
	p.once.Do(func() {
		p.mu.Lock()
		code := 0
		errMsg := ""
		if err != nil {
			code = 1
			errMsg = err.Error()
		}
		p.exitCode = code
		p.exitErr = errMsg
		if p.client != nil {
			p.client.Close()
		}
		if p.listener != nil {
			p.listener.Close()
		}
		p.mu.Unlock()
		p.onExit(p.spec.Name, code, errMsg)
		close(p.done)
	})
}

func (p *sshProcess) acceptLoop(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go p.handleSOCKS(conn)
	}
}

func (p *sshProcess) handleSOCKS(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(conn)
	// Greeting.
	header := make([]byte, 2)
	if _, err := io.ReadFull(r, header); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	useAuth := p.cfg.SocksUser != ""
	if useAuth {
		offered := false
		for _, m := range methods {
			if m == 0x02 {
				offered = true
			}
		}
		if !offered {
			_, _ = conn.Write([]byte{5, 0xff})
			return
		}
		if _, err := conn.Write([]byte{5, 0x02}); err != nil {
			return
		}
		if err := p.authSOCKS(r, conn); err != nil {
			return
		}
	} else {
		if _, err := conn.Write([]byte{5, 0x00}); err != nil {
			return
		}
	}
	// Request.
	req := make([]byte, 4)
	if _, err := io.ReadFull(r, req); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 0x01 {
		_, _ = conn.Write([]byte{5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, err := readSOCKSAddr(r, req[3])
	if err != nil {
		_, _ = conn.Write([]byte{5, 0x08, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(r, portBytes); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes)
	dest := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	p.mu.Lock()
	client := p.client
	p.mu.Unlock()
	if client == nil {
		_, _ = conn.Write([]byte{5, 0x01, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	type dialResult struct {
		c   net.Conn
		err error
	}
	ch := make(chan dialResult, 1)
	go func() {
		c, derr := client.Dial("tcp", dest)
		ch <- dialResult{c, derr}
	}()
	var remote net.Conn
	select {
	case res := <-ch:
		if res.err != nil {
			_, _ = conn.Write([]byte{5, 0x05, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		remote = res.c
	case <-time.After(15 * time.Second):
		_, _ = conn.Write([]byte{5, 0x04, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	if _, err := conn.Write([]byte{5, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, r)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, remote)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (p *sshProcess) authSOCKS(r *bufio.Reader, conn net.Conn) error {
	ver, err := r.ReadByte()
	if err != nil || ver != 0x01 {
		return fmt.Errorf("bad auth version")
	}
	ulen, err := r.ReadByte()
	if err != nil {
		return err
	}
	user := make([]byte, int(ulen))
	if _, err := io.ReadFull(r, user); err != nil {
		return err
	}
	plen, err := r.ReadByte()
	if err != nil {
		return err
	}
	pass := make([]byte, int(plen))
	if _, err := io.ReadFull(r, pass); err != nil {
		return err
	}
	okUser := subtle.ConstantTimeCompare(user, []byte(p.cfg.SocksUser)) == 1
	okPass := subtle.ConstantTimeCompare(pass, []byte(p.cfg.SocksPass)) == 1
	if !okUser || !okPass {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return fmt.Errorf("SOCKS5 authentication failed")
	}
	_, err = conn.Write([]byte{0x01, 0x00})
	return err
}

func readSOCKSAddr(r *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		l, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", fmt.Errorf("unsupported address type")
	}
}

func sshAuth(cfg *engine.BuiltinSpec) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if cfg.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if cfg.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(cfg.PrivateKey), []byte(cfg.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(cfg.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("parse SSH private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("SSH authentication requires a password or private key")
	}
	return methods, nil
}

func hostKeyCallback(path string, pinned *atomic.Bool) (ssh.HostKeyCallback, error) {
	if path == "" {
		return nil, fmt.Errorf("known_hosts path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		f.Close()
	}
	base, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("load SSH known_hosts: %w", err)
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := base(hostname, remote, key)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if errors.As(err, &keyErr) && len(keyErr.Want) == 0 {
			f, ferr := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if ferr != nil {
				return fmt.Errorf("pin SSH host key: %w", ferr)
			}
			_, werr := fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(hostname)}, key))
			cerr := f.Close()
			if werr != nil {
				return werr
			}
			if cerr != nil {
				return cerr
			}
			pinned.Store(true)
			return nil
		}
		return fmt.Errorf("SSH host key verification failed for %s: %w", hostname, err)
	}, nil
}

func (p *sshProcess) Write(text string) error {
	return fmt.Errorf("SSH process is not interactive")
}

func (p *sshProcess) Stop(grace time.Duration) {
	p.mu.Lock()
	client := p.client
	listener := p.listener
	p.mu.Unlock()
	if listener != nil {
		listener.Close()
	}
	if client != nil {
		client.Close()
	}
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

func (p *sshProcess) ForceKill() { p.finish(errors.New("SSH process killed")) }

func (p *sshProcess) Done() <-chan struct{} { return p.done }

func (p *sshProcess) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitCode
}

func (p *sshProcess) ExitError() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitErr
}
