// Package config holds runtime configuration parsed from CLI flags and
// MTA_BOUNCER_* environment variables.
package config

import (
	"fmt"
	"strings"
)

// Mode is the listener protocol mode.
type Mode int

const (
	ModePlain    Mode = iota // plaintext SMTP, no TLS advertised
	ModeStartTLS             // plaintext SMTP, STARTTLS advertised
	ModeTLS                  // implicit TLS (handshake before SMTP)
)

func (m Mode) String() string {
	switch m {
	case ModePlain:
		return "plain"
	case ModeStartTLS:
		return "starttls"
	case ModeTLS:
		return "tls"
	}
	return "unknown"
}

// ParseMode parses a textual mode name.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "plain":
		return ModePlain, nil
	case "starttls":
		return ModeStartTLS, nil
	case "tls":
		return ModeTLS, nil
	}
	return 0, fmt.Errorf("unknown listener mode %q (want plain|starttls|tls)", s)
}

// ListenerSpec describes one SMTP listener.
type ListenerSpec struct {
	Addr  string
	Mode  Mode
	Proxy bool // expect PROXY protocol header
}

func (l ListenerSpec) String() string {
	s := l.Addr + "," + l.Mode.String()
	if l.Proxy {
		s += ",proxy"
	}
	return s
}

// ParseListenerSpec parses a single "addr,mode[,proxy]" string.
func ParseListenerSpec(s string) (ListenerSpec, error) {
	parts := strings.Split(s, ",")
	if len(parts) < 2 || len(parts) > 3 {
		return ListenerSpec{}, fmt.Errorf("listener spec %q must be addr,mode[,proxy]", s)
	}
	addr := strings.TrimSpace(parts[0])
	if addr == "" {
		return ListenerSpec{}, fmt.Errorf("listener spec %q has empty addr", s)
	}
	mode, err := ParseMode(parts[1])
	if err != nil {
		return ListenerSpec{}, fmt.Errorf("listener spec %q: %w", s, err)
	}
	spec := ListenerSpec{Addr: addr, Mode: mode}
	if len(parts) == 3 {
		tag := strings.ToLower(strings.TrimSpace(parts[2]))
		if tag != "proxy" {
			return ListenerSpec{}, fmt.Errorf("listener spec %q: unknown option %q (want \"proxy\")", s, parts[2])
		}
		spec.Proxy = true
	}
	return spec, nil
}

// TLSConfig holds certificate sourcing knobs.
type TLSConfig struct {
	CertPath        string
	KeyPath         string
	ReloadStrategy  string // "fsnotify" | "sighup" | "off"
	MinVersion      string // "1.2" | "1.3"
	SelfSigned      bool
	SelfSignedHosts []string
	SelfSignedCache string
}

// Config bundles all runtime settings.
type Config struct {
	Domain          string
	RulesFile       string
	Listeners       []ListenerSpec
	TLS             TLSConfig
	ProxyTrust      []string
	MaxMessageBytes int64
	HealthListen    string
	LogFormat       string
	LogLevel        string
	ReadTimeoutSec  int
	WriteTimeoutSec int
}

// Validate checks for required cross-field invariants.
func (c *Config) Validate() error {
	if c.RulesFile == "" {
		return fmt.Errorf("--rules-file is required (path to rules JSON)")
	}
	if len(c.Listeners) == 0 {
		return fmt.Errorf("at least one --listen is required")
	}
	needsTLS := false
	for _, l := range c.Listeners {
		if l.Mode == ModeStartTLS || l.Mode == ModeTLS {
			needsTLS = true
		}
	}
	if needsTLS {
		hasFile := c.TLS.CertPath != "" && c.TLS.KeyPath != ""
		if !hasFile && !c.TLS.SelfSigned {
			return fmt.Errorf("TLS listener configured but no --tls-cert/--tls-key and --tls-self-signed is off")
		}
		if (c.TLS.CertPath == "") != (c.TLS.KeyPath == "") {
			return fmt.Errorf("--tls-cert and --tls-key must be provided together")
		}
	}
	switch strings.ToLower(c.LogFormat) {
	case "", "json", "text":
	default:
		return fmt.Errorf("unknown --log-format %q (want json|text)", c.LogFormat)
	}
	switch strings.ToLower(c.LogLevel) {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("unknown --log-level %q", c.LogLevel)
	}
	switch strings.ToLower(c.TLS.ReloadStrategy) {
	case "", "off", "fsnotify", "sighup":
	default:
		return fmt.Errorf("unknown --tls-reload %q (want fsnotify|sighup|off)", c.TLS.ReloadStrategy)
	}
	return nil
}

// SplitCSV trims and splits a comma-separated string, dropping empties.
func SplitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// SplitListSemi splits a `;`-separated list (used for env variables whose
// individual entries already contain commas, e.g. MTA_BOUNCER_LISTEN).
func SplitListSemi(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ";")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}
