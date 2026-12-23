// Package privilege manages the narrow privileged helper used for system-wide
// TUN networking, DNS changes, kill-switch firewall rules and crash cleanup.
// The unprivileged UI process never runs engines as root directly.
package privilege

// Command is sent from the application to the helper.
type Command struct {
	Type               string   `json:"type"` // start, stop, stdin, killswitch, dns, ping, status
	ID                 string   `json:"id,omitempty"`
	Name               string   `json:"name,omitempty"`
	Binary             string   `json:"binary,omitempty"`
	Args               []string `json:"args,omitempty"`
	Env                []string `json:"env,omitempty"`
	Dir                string   `json:"dir,omitempty"`
	TUNName            string   `json:"tunName,omitempty"`
	KillSwitch         bool     `json:"killSwitch,omitempty"`
	IPv6LeakProtection bool     `json:"ipv6LeakProtection,omitempty"`
	DNS                []string `json:"dns,omitempty"`
	ServerIPs          []string `json:"serverIps,omitempty"`
	Data               string   `json:"data,omitempty"`
}

// Message is sent from the helper to the application.
type Message struct {
	Type   string `json:"type"` // started, line, exit, log, error, pong, cleaned
	Name   string `json:"name,omitempty"`
	Stream string `json:"stream,omitempty"`
	Text   string `json:"text,omitempty"`
	Level  string `json:"level,omitempty"`
	Code   int    `json:"code,omitempty"`
	PID    int    `json:"pid,omitempty"`
	Error  string `json:"error,omitempty"`
}
