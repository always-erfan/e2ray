//go:build linux

package privilege

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	stateDir     = "/run/e2ray"
	stateFile    = "/run/e2ray/state.json"
	resolvPath   = "/etc/resolv.conf"
	resolvBackup = "/run/e2ray/resolv.conf.bak"
	nftTable     = "e2ray"
	nftTable6    = "e2ray6"
)

// helperState is persisted so a crashed helper can be cleaned up safely.
type helperState struct {
	PID                int      `json:"pid"`
	Name               string   `json:"name"`
	TUNName            string   `json:"tunName"`
	KillSwitch         bool     `json:"killSwitch"`
	IPv6LeakProtection bool     `json:"ipv6LeakProtection,omitempty"`
	InterfaceDNS       string   `json:"interfaceDns,omitempty"`
	DNS                []string `json:"dns,omitempty"`
	ResolvBackupPath   string   `json:"resolvBackupPath,omitempty"`
	ResolvExisted      bool     `json:"resolvExisted"`
	ResolvMode         uint32   `json:"resolvMode,omitempty"`
	Resolvectl         bool     `json:"resolvectl"`
}

type linuxHelper struct {
	mu         sync.Mutex
	writeMu    sync.Mutex
	enc        *json.Encoder
	cmd        *exec.Cmd
	stdin      io.WriteCloser
	name       string
	tunName    string
	doneProc   chan struct{}
	stopping   bool
	state      helperState
	started    bool
	cleanupRun bool
}

func (h *linuxHelper) send(m Message) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	_ = h.enc.Encode(m)
}

func (h *linuxHelper) log(level, text string) {
	h.send(Message{Type: "log", Level: level, Text: text})
}

// RunHelper is the privileged helper entry point on Linux.
func RunHelper() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("helper must run with root privileges")
	}
	// Clean any stale state from an earlier crash before accepting a session.
	cleanupStaleNative()
	h := &linuxHelper{enc: json.NewEncoder(os.Stdout)}
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		<-sig
		h.shutdown()
		os.Exit(0)
	}()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var cmd Command
		if err := json.Unmarshal([]byte(line), &cmd); err != nil {
			h.send(Message{Type: "error", Error: "invalid helper command: " + err.Error()})
			continue
		}
		if err := h.handle(cmd); err != nil {
			h.send(Message{Type: "error", Name: cmd.Name, Error: err.Error()})
		}
	}
	// EOF means the UI process exited; always clean up.
	h.shutdown()
	return nil
}

// RunCleanup is the elevated one-shot stale-state cleanup entry point.
func RunCleanup() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("cleanup requires root privileges")
	}
	cleanupStaleNative()
	return nil
}

func (h *linuxHelper) handle(cmd Command) error {
	switch cmd.Type {
	case "ping":
		h.send(Message{Type: "pong"})
		return nil
	case "start":
		return h.start(cmd)
	case "stop":
		h.stopProcess()
		return nil
	case "stdin":
		h.mu.Lock()
		w := h.stdin
		h.mu.Unlock()
		if w == nil {
			return fmt.Errorf("no interactive process")
		}
		_, err := io.WriteString(w, cmd.Data)
		return err
	case "killswitch":
		return h.applyKillSwitch(cmd.ServerIPs, cmd.TUNName, cmd.DNS)
	case "ipv6leak":
		return h.applyIPv6Leak(cmd.TUNName, cmd.ServerIPs)
	case "dns":
		return h.applyDNS(cmd.TUNName, cmd.DNS)
	case "restore":
		h.cleanupNetwork()
		return nil
	default:
		return fmt.Errorf("unknown helper command %q", cmd.Type)
	}
}

func (h *linuxHelper) start(cmd Command) error {
	h.mu.Lock()
	if h.cmd != nil {
		h.mu.Unlock()
		return fmt.Errorf("a helper session is already running")
	}
	h.mu.Unlock()

	binary, err := validateBinary(cmd.Binary)
	if err != nil {
		return err
	}
	for _, a := range cmd.Args {
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("invalid argument")
		}
	}
	c := exec.Command(binary, cmd.Args...)
	c.Dir = cmd.Dir
	env := os.Environ()
	env = append(env, "E2RAY_HELPER=1")
	for _, e := range cmd.Env {
		if strings.Contains(e, "=") && !strings.HasPrefix(e, "LD_PRELOAD=") && !strings.HasPrefix(e, "LD_LIBRARY_PATH=") {
			env = append(env, e)
		}
	}
	c.Env = env
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := c.StderrPipe()
	if err != nil {
		return err
	}
	stdin, err := c.StdinPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("start %s: %w", cmd.Name, err)
	}
	h.mu.Lock()
	h.cmd = c
	h.stdin = stdin
	h.name = cmd.Name
	h.tunName = cmd.TUNName
	h.doneProc = make(chan struct{})
	done := h.doneProc
	h.started = true
	h.state = helperState{
		PID:     c.Process.Pid,
		Name:    cmd.Name,
		TUNName: cmd.TUNName,
		DNS:     append([]string(nil), cmd.DNS...),
	}
	h.mu.Unlock()

	_ = os.MkdirAll(stateDir, 0o755)
	h.persistState()

	if cmd.KillSwitch {
		if err := h.applyKillSwitch(cmd.ServerIPs, cmd.TUNName, cmd.DNS); err != nil {
			h.stopProcess()
			h.cleanupNetwork()
			_ = os.Remove(stateFile)
			return fmt.Errorf("enable kill switch: %w", err)
		}
	}
	if cmd.IPv6LeakProtection {
		if err := h.applyIPv6Leak(cmd.TUNName, cmd.ServerIPs); err != nil {
			h.stopProcess()
			h.cleanupNetwork()
			_ = os.Remove(stateFile)
			return fmt.Errorf("enable IPv6 leak protection: %w", err)
		}
	}
	// Report readiness only after firewall rules are active, so the UI never
	// believes traffic is protected while firewall rules are still missing.
	h.send(Message{Type: "started", Name: cmd.Name, PID: c.Process.Pid})
	if len(cmd.DNS) > 0 && cmd.TUNName != "" {
		go h.configureDNSWhenReady(cmd.TUNName, cmd.DNS)
	}

	var wg sync.WaitGroup
	scan := func(r io.Reader, stream string) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			h.send(Message{Type: "line", Name: cmd.Name, Stream: stream, Text: sc.Text()})
		}
	}
	wg.Add(2)
	go scan(stdout, "stdout")
	go scan(stderr, "stderr")

	go func() {
		err := c.Wait()
		wg.Wait()
		code := 0
		errMsg := ""
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = 1
			}
			errMsg = err.Error()
		}
		h.mu.Lock()
		h.cmd = nil
		h.stdin = nil
		h.mu.Unlock()
		h.cleanupNetwork()
		_ = os.Remove(stateFile)
		h.send(Message{Type: "exit", Name: cmd.Name, Code: code, Error: errMsg})
		close(done)
	}()
	return nil
}

// configureDNSWhenReady waits for the TUN interface to appear and then points
// the system resolver at the tunnel DNS servers. It never blocks session start.
func (h *linuxHelper) configureDNSWhenReady(tunName string, dns []string) {
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		alive := h.cmd != nil
		h.mu.Unlock()
		if !alive {
			return
		}
		if iface, err := net.InterfaceByName(tunName); err == nil && iface.Flags&net.FlagUp != 0 {
			// Give the engine a moment to finish interface configuration.
			time.Sleep(400 * time.Millisecond)
			h.mu.Lock()
			stillRunning := h.cmd != nil
			h.mu.Unlock()
			if !stillRunning {
				return
			}
			if err := h.applyDNS(tunName, dns); err != nil {
				h.log("warn", "configure DNS: "+err.Error())
			}
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	h.log("warn", "tunnel interface "+tunName+" did not appear in time; DNS was not changed")
}

func (h *linuxHelper) stopProcess() {
	h.mu.Lock()
	c := h.cmd
	done := h.doneProc
	h.mu.Unlock()
	if c == nil || c.Process == nil {
		return
	}
	_ = syscall.Kill(-c.Process.Pid, syscall.SIGTERM)
	if done != nil {
		select {
		case <-done:
			return
		case <-time.After(5 * time.Second):
		}
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (h *linuxHelper) shutdown() {
	h.mu.Lock()
	if h.cleanupRun {
		h.mu.Unlock()
		return
	}
	h.cleanupRun = true
	h.mu.Unlock()
	h.stopProcess()
	h.cleanupNetwork()
	_ = os.Remove(stateFile)
}

func (h *linuxHelper) persistState() {
	h.mu.Lock()
	st := h.state
	h.mu.Unlock()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		_ = os.Rename(tmp, stateFile)
	}
}

func validateBinary(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("engine binary path is empty")
	}
	if !filepath.IsAbs(path) {
		resolved, err := exec.LookPath(path)
		if err != nil {
			return "", fmt.Errorf("engine binary %q not found", path)
		}
		path = resolved
	}
	requestedBase := strings.ToLower(strings.TrimSuffix(filepath.Base(path), ".exe"))
	if !allowedEngineName(requestedBase) {
		return "", fmt.Errorf("refusing to run unrecognized engine binary %q", requestedBase)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve engine binary: %w", err)
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(real), ".exe"))
	if !allowedEngineName(base) {
		return "", fmt.Errorf("refusing to run unrecognized engine binary %q", base)
	}
	if base != requestedBase && !strings.HasPrefix(base, requestedBase+"-") && !strings.HasPrefix(base, requestedBase+".") {
		return "", fmt.Errorf("engine binary %q resolves to mismatched target %q", requestedBase, base)
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("stat engine binary: %w", err)
	}
	if !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return "", fmt.Errorf("engine binary is not executable")
	}
	if st.Mode()&0o022 != 0 {
		return "", fmt.Errorf("refusing to run group- or world-writable engine binary %q", real)
	}
	return real, nil
}

func allowedEngineName(base string) bool {
	switch strings.ToLower(strings.TrimSuffix(base, ".exe")) {
	case "sing-box", "xray", "openvpn", "openconnect":
		return true
	}
	return false
}

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func validIPs(values []string) ([]string, error) {
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		ip := net.ParseIP(v)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP address %q", v)
		}
		out = append(out, ip.String())
	}
	return out, nil
}

func nftBinary() (string, error) {
	for _, p := range []string{"/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath("nft"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("nftables (nft) is not installed; install nftables to use the kill switch")
}

func killSwitchRules(serverIPs []string, tunName string, dns []string) (string, error) {
	if !ifaceRe.MatchString(tunName) {
		return "", fmt.Errorf("invalid tunnel interface name %q", tunName)
	}
	ips, err := validIPs(serverIPs)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("kill switch requires at least one resolved server IP")
	}
	dnsIPs, err := validIPs(dns)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy drop;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	fmt.Fprintf(&b, "    oifname %q accept\n", tunName)
	b.WriteString("    ct state established,related accept\n")
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			fmt.Fprintf(&b, "    ip6 daddr %s accept\n", ip)
		} else {
			fmt.Fprintf(&b, "    ip daddr %s accept\n", ip)
		}
	}
	for _, ip := range dnsIPs {
		if strings.Contains(ip, ":") {
			fmt.Fprintf(&b, "    ip6 daddr %s udp dport 53 accept\n", ip)
			fmt.Fprintf(&b, "    ip6 daddr %s tcp dport 53 accept\n", ip)
		} else {
			fmt.Fprintf(&b, "    ip daddr %s udp dport 53 accept\n", ip)
			fmt.Fprintf(&b, "    ip daddr %s tcp dport 53 accept\n", ip)
		}
	}
	b.WriteString("    meta l4proto udp udp sport 68 udp dport 67 accept\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func (h *linuxHelper) applyKillSwitch(serverIPs []string, tunName string, dns []string) error {
	rules, err := killSwitchRules(serverIPs, tunName, dns)
	if err != nil {
		return err
	}
	nft, err := nftBinary()
	if err != nil {
		return err
	}
	// Remove any existing table first.
	_ = exec.Command(nft, "delete", "table", "inet", nftTable).Run()
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("apply kill switch: %v: %s", err, strings.TrimSpace(string(out)))
	}
	dnsIPs, _ := validIPs(dns)
	h.mu.Lock()
	h.state.KillSwitch = true
	h.state.TUNName = tunName
	h.state.DNS = dnsIPs
	h.mu.Unlock()
	h.persistState()
	h.log("info", "kill switch enabled on interface "+tunName)
	return nil
}

// applyIPv6Leak blocks IPv6 traffic that would bypass the tunnel interface.
// Traffic emitted through the TUN interface is allowed; all other IPv6
// egress is dropped, preventing leaks to the physical LAN/ISP when the tunnel
// only carries IPv4 or fails to capture IPv6 routes.
func ipv6LeakRules(tunName string, serverIPs []string) (string, error) {
	if !ifaceRe.MatchString(tunName) {
		return "", fmt.Errorf("invalid tunnel interface name %q", tunName)
	}
	ips, err := validIPs(serverIPs)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip6 %s {\n", nftTable6)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy drop;\n")
	b.WriteString("    oifname \"lo\" accept\n")
	fmt.Fprintf(&b, "    oifname %q accept\n", tunName)
	b.WriteString("    ip6 daddr fe80::/10 accept\n")
	b.WriteString("    meta l4proto udp udp sport 546 udp dport 547 accept\n")
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			fmt.Fprintf(&b, "    ip6 daddr %s accept\n", ip)
		}
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func (h *linuxHelper) applyIPv6Leak(tunName string, serverIPs []string) error {
	rules, err := ipv6LeakRules(tunName, serverIPs)
	if err != nil {
		return err
	}
	nft, err := nftBinary()
	if err != nil {
		return err
	}
	_ = exec.Command(nft, "delete", "table", "ip6", nftTable6).Run()
	cmd := exec.Command(nft, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("apply IPv6 leak protection: %v: %s", err, strings.TrimSpace(string(out)))
	}
	h.mu.Lock()
	h.state.IPv6LeakProtection = true
	h.state.TUNName = tunName
	h.mu.Unlock()
	h.persistState()
	h.log("info", "IPv6 leak protection enabled for interface "+tunName)
	return nil
}

func (h *linuxHelper) applyDNS(tunName string, dns []string) error {
	if !ifaceRe.MatchString(tunName) {
		return fmt.Errorf("invalid tunnel interface name %q", tunName)
	}
	servers, err := validIPs(dns)
	if err != nil {
		return err
	}
	if len(servers) == 0 {
		servers = []string{"1.1.1.1", "1.0.0.1"}
	}
	if _, err := exec.LookPath("resolvectl"); err == nil {
		if err := exec.Command("resolvectl", "--version").Run(); err == nil {
			args := append([]string{"dns", tunName}, servers...)
			if out, err := exec.Command("resolvectl", args...).CombinedOutput(); err == nil {
				_ = exec.Command("resolvectl", "domain", tunName, "~.").Run()
				_ = exec.Command("resolvectl", "default-route", tunName, "true").Run()
				h.mu.Lock()
				h.state.InterfaceDNS = tunName
				h.state.Resolvectl = true
				h.state.DNS = servers
				h.mu.Unlock()
				h.persistState()
				h.log("info", "DNS configured with systemd-resolved on "+tunName)
				return nil
			} else {
				h.log("warn", "resolvectl failed, falling back to resolv.conf: "+strings.TrimSpace(string(out)))
			}
		}
	}
	// Fallback: direct resolv.conf management. Never overwrite a symlink;
	// that would corrupt a systemd-resolved stub resolver.
	info, err := os.Lstat(resolvPath)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", resolvPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("systemd-resolved is not active and %s is a symlink; configure a DNS resolver backend", resolvPath)
	}
	original, err := os.ReadFile(resolvPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", resolvPath, err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(resolvBackup, original, 0o600); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Managed by e2ray while connected; restored on disconnect.\n")
	for _, s := range servers {
		fmt.Fprintf(&b, "nameserver %s\n", s)
	}
	if err := os.WriteFile(resolvPath, []byte(b.String()), info.Mode().Perm()); err != nil {
		return fmt.Errorf("write %s: %w", resolvPath, err)
	}
	h.mu.Lock()
	h.state.InterfaceDNS = tunName
	h.state.Resolvectl = false
	h.state.ResolvBackupPath = resolvBackup
	h.state.ResolvExisted = true
	h.state.ResolvMode = uint32(info.Mode().Perm())
	h.state.DNS = servers
	h.mu.Unlock()
	h.persistState()
	h.log("info", "DNS configured in /etc/resolv.conf")
	return nil
}

func (h *linuxHelper) cleanupNetwork() {
	h.mu.Lock()
	st := h.state
	h.state.KillSwitch = false
	h.state.IPv6LeakProtection = false
	h.state.InterfaceDNS = ""
	h.mu.Unlock()
	if nft, err := nftBinary(); err == nil {
		_ = exec.Command(nft, "delete", "table", "inet", nftTable).Run()
		_ = exec.Command(nft, "delete", "table", "ip6", nftTable6).Run()
	}
	if st.InterfaceDNS != "" {
		if st.Resolvectl {
			_ = exec.Command("resolvectl", "revert", st.InterfaceDNS).Run()
		} else if st.ResolvBackupPath != "" {
			restoreResolv(st.ResolvBackupPath, resolvPath, os.FileMode(st.ResolvMode))
		}
	}
	_ = os.Remove(resolvBackup)
}

func restoreResolv(backup, target string, mode os.FileMode) {
	data, err := os.ReadFile(backup)
	if err != nil {
		return
	}
	if mode == 0 {
		mode = 0o644
	}
	_ = os.WriteFile(target, data, mode)
	_ = os.Chmod(target, mode)
}

// cleanupStaleNative removes firewall state and restores DNS after an
// unclean shutdown of the helper. It is safe to call when no state exists.
func cleanupStaleNative() {
	if nft, err := nftBinary(); err == nil {
		_ = exec.Command(nft, "delete", "table", "inet", nftTable).Run()
		_ = exec.Command(nft, "delete", "table", "ip6", nftTable6).Run()
	}
	data, err := os.ReadFile(stateFile)
	if err == nil {
		var st helperState
		if json.Unmarshal(data, &st) == nil {
			if st.InterfaceDNS != "" {
				if st.Resolvectl {
					_ = exec.Command("resolvectl", "revert", st.InterfaceDNS).Run()
				} else if st.ResolvBackupPath != "" {
					restoreResolv(st.ResolvBackupPath, resolvPath, os.FileMode(st.ResolvMode))
				}
			}
			if st.PID > 0 {
				// Only kill if the recorded process is still a live helper
				// child; check its command line for the expected name prefix.
				if _, err := os.Stat("/proc/" + strconv.Itoa(st.PID)); err == nil {
					if cmdline, rerr := os.ReadFile("/proc/" + strconv.Itoa(st.PID) + "/cmdline"); rerr == nil {
						if strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), "e2ray") ||
							strings.Contains(string(cmdline), "openvpn") || strings.Contains(string(cmdline), "openconnect") ||
							strings.Contains(string(cmdline), "sing-box") || strings.Contains(string(cmdline), "xray") {
							_ = syscall.Kill(-st.PID, syscall.SIGTERM)
						}
					}
				}
			}
		}
	}
	_ = os.Remove(stateFile)
	_ = os.Remove(resolvBackup)
}

// HasStaleState reports whether a previous helper session left state behind.
func HasStaleState() bool {
	_, err := os.Stat(stateFile)
	return err == nil
}

// CleanupStale launches an elevated cleanup if stale state exists.
func CleanupStale() error {
	if !HasStaleState() {
		return nil
	}
	if os.Geteuid() == 0 {
		cleanupStaleNative()
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	if path, err := exec.LookPath("pkexec"); err == nil {
		cmd = exec.Command(path, exe, "--helper-cleanup")
	} else if path, err := exec.LookPath("sudo"); err == nil {
		cmd = exec.Command(path, "-n", exe, "--helper-cleanup")
	}
	if cmd == nil {
		return fmt.Errorf("stale helper state exists but no elevation tool is available")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("stale state cleanup failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// DirectNative is used when the application already runs as root.
func DirectNative() bool { return os.Geteuid() == 0 }

// NeedsElevation reports whether privileged engine processes need the helper.
func NeedsElevation() bool {
	if os.Getenv("E2RAY_PRIVILEGE_DIRECT") == "1" {
		return false
	}
	// Always use the helper transport on Linux so firewall rules, DNS changes
	// and cleanup state are applied even when the UI itself runs as root.
	return true
}
