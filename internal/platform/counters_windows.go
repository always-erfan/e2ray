//go:build windows

package platform

import "fmt"

// InterfaceCounters is not implemented on Windows in this release; stats come
// from the engine API when available.
func InterfaceCounters(name string) (rx, tx int64, err error) {
	return 0, 0, fmt.Errorf("interface counters are not available on Windows")
}
