//go:build linux

package platform

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// InterfaceCounters reads byte counters from sysfs for a named interface.
func InterfaceCounters(name string) (rx, tx int64, err error) {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return 0, 0, fmt.Errorf("invalid interface name")
	}
	read := func(stat string) (int64, error) {
		data, err := os.ReadFile("/sys/class/net/" + name + "/statistics/" + stat)
		if err != nil {
			return 0, err
		}
		return strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	}
	rx, err = read("rx_bytes")
	if err != nil {
		return 0, 0, err
	}
	tx, err = read("tx_bytes")
	if err != nil {
		return 0, 0, err
	}
	return rx, tx, nil
}
