//go:build windows

package privilege

// helper_windows is intentionally empty: RunHelper and cleanup entry points
// are implemented in client_windows.go for builds that do not use the Linux
// helper transport.
