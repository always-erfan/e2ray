//go:build linux

package platform

import (
	"os"
	"testing"
)

func TestParseProcIP(t *testing.T) {
	if got := parseProcIP("0101A8C0"); got != "192.168.1.1" {
		t.Fatalf("parseProcIP = %q", got)
	}
	for _, bad := range []string{"", "123", "zzzzzzzz"} {
		if got := parseProcIP(bad); got != "" {
			t.Errorf("parseProcIP(%q) = %q, want empty", bad, got)
		}
	}
}

func TestInterfaceCountersValidation(t *testing.T) {
	if _, _, err := InterfaceCounters(""); err == nil {
		t.Error("empty interface accepted")
	}
	if _, _, err := InterfaceCounters("../lo"); err == nil {
		t.Error("path traversal interface accepted")
	}
	if _, _, err := InterfaceCounters("lo"); err != nil {
		t.Errorf("loopback counters unavailable: %v", err)
	}
}

func TestSystemDNSIsReadOnly(t *testing.T) {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		for _, dns := range systemDNS() {
			if dns == "" {
				t.Error("empty DNS entry")
			}
		}
	}
}
