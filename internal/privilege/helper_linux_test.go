//go:build linux

package privilege

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKillSwitchRules(t *testing.T) {
	rules, err := killSwitchRules([]string{"203.0.113.5", "2001:db8::5"}, "e2ray0", []string{"1.1.1.1", "2606:4700:4700::1111"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table inet e2ray {",
		"policy drop;",
		`oifname "lo" accept`,
		`oifname "e2ray0" accept`,
		"ct state established,related accept",
		"ip daddr 203.0.113.5 accept",
		"ip6 daddr 2001:db8::5 accept",
		"ip daddr 1.1.1.1 udp dport 53 accept",
		"ip6 daddr 2606:4700:4700::1111 tcp dport 53 accept",
		"udp sport 68 udp dport 67 accept",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules missing %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "ip daddr 1.1.1.1 accept\n") {
		t.Error("DNS IP was allowed for every port instead of only port 53")
	}
	if _, err := killSwitchRules(nil, "e2ray0", nil); err == nil {
		t.Error("kill switch accepted without server IPs")
	}
	if _, err := killSwitchRules([]string{"203.0.113.5"}, "bad iface", nil); err == nil {
		t.Error("kill switch accepted invalid interface")
	}
	if _, err := killSwitchRules([]string{"not-an-ip"}, "e2ray0", nil); err == nil {
		t.Error("kill switch accepted invalid server IP")
	}
	if _, err := killSwitchRules([]string{"203.0.113.5"}, "e2ray0", []string{"bad dns"}); err == nil {
		t.Error("kill switch accepted invalid DNS IP")
	}
}

func TestIPv6LeakRules(t *testing.T) {
	rules, err := ipv6LeakRules("e2ray0", []string{"203.0.113.5", "2001:db8::5"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table ip6 e2ray6 {", "policy drop;", `oifname "e2ray0" accept`,
		"ip6 daddr fe80::/10 accept", "ip6 daddr 2001:db8::5 accept",
		"udp sport 546 udp dport 547 accept",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules missing %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "203.0.113.5") {
		t.Error("IPv4 server address included in IPv6 rules")
	}
	if _, err := ipv6LeakRules("a;rm", nil); err == nil {
		t.Error("invalid interface accepted")
	}
	if _, err := ipv6LeakRules("e2ray0", []string{"bad"}); err == nil {
		t.Error("invalid server IP accepted")
	}
}

func TestValidateBinary(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "sing-box")
	writeExec := func(path, name string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(path, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.MkdirAll(filepath.Join(dir, "engines"), 0o755); err != nil {
		t.Fatal(err)
	}
	good = writeExec(filepath.Join(dir, "engines"), "sing-box", 0o755)
	resolved, err := validateBinary(good)
	if err != nil || resolved != good {
		t.Fatalf("valid binary rejected: %q, %v", resolved, err)
	}
	worldWritable := writeExec(filepath.Join(dir, "engines"), "xray", 0o775)
	if _, err := validateBinary(worldWritable); err == nil {
		t.Error("group-writable binary accepted")
	}
	unknown := writeExec(dir, "bash", 0o755)
	if _, err := validateBinary(unknown); err == nil {
		t.Error("unrecognized engine binary accepted")
	}
	if _, err := validateBinary(""); err == nil {
		t.Error("empty binary accepted")
	}
	if _, err := validateBinary(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing binary accepted")
	}
	if _, err := validateBinary(dir); err == nil {
		t.Error("directory accepted as binary")
	}
	link := filepath.Join(dir, "openvpn")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := validateBinary(link); err == nil {
		t.Error("symlink whose target is named sing-box was accepted as openvpn")
	}
}

func TestValidIPsAndInterfaceRegex(t *testing.T) {
	got, err := validIPs([]string{" 1.1.1.1 ", "", "2001:0db8::1"})
	if err != nil || len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "2001:db8::1" {
		t.Fatalf("validIPs = %v, %v", got, err)
	}
	if _, err := validIPs([]string{"1.1.1.1/24"}); err == nil {
		t.Error("CIDR accepted as IP")
	}
	if !ifaceRe.MatchString("e2ray0") || !ifaceRe.MatchString("utun3") {
		t.Error("valid interface rejected")
	}
	for _, bad := range []string{"", "a b", "a;b", "this-name-is-way-too-long", "a\nb"} {
		if ifaceRe.MatchString(bad) {
			t.Errorf("invalid interface %q accepted", bad)
		}
	}
}

func TestPrivilegeModeSelection(t *testing.T) {
	t.Setenv("E2RAY_PRIVILEGE_DIRECT", "1")
	if NeedsElevation() {
		t.Error("direct mode should not request helper elevation")
	}
	t.Setenv("E2RAY_PRIVILEGE_DIRECT", "")
	if !NeedsElevation() {
		t.Error("normal mode must use the privileged helper even when running as root")
	}
	if DirectNative() != (os.Geteuid() == 0) {
		t.Error("DirectNative disagrees with effective UID")
	}
}

func TestProtocolRoundTrip(t *testing.T) {
	cmd := Command{
		Type: "start", ID: "p1", Name: "sing-box", Binary: "/opt/sing-box",
		Args: []string{"run"}, TUNName: "e2ray0", KillSwitch: true, IPv6LeakProtection: true,
		DNS: []string{"1.1.1.1"}, ServerIPs: []string{"203.0.113.5"},
	}
	data, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	var back Command
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Type != "start" || !back.KillSwitch || !back.IPv6LeakProtection || len(back.ServerIPs) != 1 {
		t.Fatalf("round trip = %+v", back)
	}
	for _, want := range []string{"ipv6LeakProtection", "killSwitch", "serverIps", "tunName"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("marshaled command missing %q: %s", want, data)
		}
	}
}

func TestRestoreResolvPreservesMode(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "resolv.conf.bak")
	target := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(backup, []byte("nameserver 192.0.2.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	restoreResolv(backup, target, 0o640)
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "nameserver 192.0.2.53\n" {
		t.Fatalf("restored content = %q", data)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("restored mode = %o, want 640", info.Mode().Perm())
	}
	restoreResolv(backup, target, 0)
	info, err = os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("default restored mode = %o, want 644", info.Mode().Perm())
	}
}
