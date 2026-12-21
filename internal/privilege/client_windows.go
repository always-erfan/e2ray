//go:build windows

package privilege

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// StartHelper is not supported on Windows. The application must be launched
// with administrator rights so engines can create a TUN interface.
func StartHelper() (*HelperClient, error) {
	return nil, fmt.Errorf("Windows requires e2ray to be started as Administrator (UAC elevation)")
}

// HelperClient is a stub type for Windows builds.
type HelperClient struct{}

func (c *HelperClient) Messages() <-chan Message { ch := make(chan Message); close(ch); return ch }
func (c *HelperClient) Send(Command) error       { return fmt.Errorf("not supported") }
func (c *HelperClient) Close() error             { return nil }
func (c *HelperClient) Wait() error              { return nil }
func (c *HelperClient) ForceKill()               {}

// RunHelper is unused on Windows.
func RunHelper() error { return fmt.Errorf("helper mode is not used on Windows") }

// RunCleanup is unused on Windows.
func RunCleanup() error { return nil }

// HasStaleState always reports false on Windows.
func HasStaleState() bool { return false }

// CleanupStale is a no-op on Windows.
func CleanupStale() error { return nil }

// DirectNative reports whether the current process is elevated.
func DirectNative() bool { return IsElevated() }

// IsElevated reports whether the current process has administrator rights.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// NeedsElevation reports whether engine processes need an external helper.
func NeedsElevation() bool {
	if os.Getenv("E2RAY_PRIVILEGE_DIRECT") == "1" {
		return false
	}
	return !IsElevated()
}
