//go:build windows

package platform

import (
	"bufio"
	"net"
	"os/exec"
	"strings"
)

// defaultRoute uses PowerShell's route table. This avoids locale-dependent
// parsing of `route print`.
func defaultRoute() (string, string) {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1; if ($r) { $a = Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 | Select-Object -First 1; Write-Output ($r.InterfaceAlias + '|' + $r.NextHop + '|' + $a.IPAddress) }").Output()
	if err != nil {
		return "", ""
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) < 3 {
		return "", ""
	}
	return parts[0], parts[2]
}

// systemDNS parses `ipconfig /all` for DNS servers. Windows localizes the
// labels, so values are validated as IP literals rather than matching label
// text.
func systemDNS() []string {
	out, err := exec.Command("ipconfig", "/all").Output()
	if err != nil {
		return nil
	}
	var dns []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	inDNS := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			inDNS = false
			continue
		}
		if strings.Contains(line, ":") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "dns") || strings.Contains(line, "DNS") || strings.Contains(line, "DNS 服务器") || strings.Contains(line, "DNS-Server") {
				inDNS = true
				// Value may be on the same line.
				if idx := strings.LastIndex(line, ":"); idx >= 0 {
					if ip := net.ParseIP(strings.TrimSpace(line[idx+1:])); ip != nil && !seen[ip.String()] {
						seen[ip.String()] = true
						dns = append(dns, ip.String())
					}
				}
				continue
			}
			inDNS = false
		}
		if inDNS {
			for _, f := range strings.Fields(line) {
				if ip := net.ParseIP(strings.Trim(f, ",")); ip != nil && !seen[ip.String()] {
					seen[ip.String()] = true
					dns = append(dns, ip.String())
				}
			}
		}
	}
	return dns
}
