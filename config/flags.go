package config

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// listenFlag implements flag.Value for repeated --listen= entries.
type listenFlag struct {
	specs *[]ListenerSpec
}

func (l *listenFlag) String() string {
	if l.specs == nil {
		return ""
	}
	parts := make([]string, 0, len(*l.specs))
	for _, s := range *l.specs {
		parts = append(parts, s.String())
	}
	return strings.Join(parts, ";")
}

func (l *listenFlag) Set(value string) error {
	spec, err := ParseListenerSpec(value)
	if err != nil {
		return err
	}
	*l.specs = append(*l.specs, spec)
	return nil
}

// Parse reads CLI args plus MTA_BOUNCER_* env vars and returns a Config.
//
// Flag definitions (matching the README):
//   --listen=addr,mode[,proxy]   repeatable
//   --tls-cert / --tls-key
//   --tls-reload                 fsnotify|sighup|off
//   --tls-min-version            1.2|1.3
//   --tls-self-signed
//   --tls-self-signed-hosts      comma-separated
//   --tls-self-signed-cache
//   --proxy-trust                comma-separated CIDRs
//   --max-message-bytes
//   --health-listen
//   --log-format                 json|text
//   --log-level                  debug|info|warn|error
//   --domain
//   --read-timeout / --write-timeout (seconds)
func Parse(args []string) (*Config, error) {
	fs := flag.NewFlagSet("mta-bouncer", flag.ContinueOnError)
	cfg := &Config{}

	fs.Var(&listenFlag{specs: &cfg.Listeners}, "listen",
		"SMTP listener spec addr,mode[,proxy]; repeatable")
	fs.StringVar(&cfg.RulesFile, "rules-file", "",
		"path to a JSON rules file (required)")
	fs.StringVar(&cfg.Domain, "domain", "mta-bouncer.local", "ESMTP greeting domain")
	fs.StringVar(&cfg.TLS.CertPath, "tls-cert", "", "TLS certificate file")
	fs.StringVar(&cfg.TLS.KeyPath, "tls-key", "", "TLS private key file")
	fs.StringVar(&cfg.TLS.ReloadStrategy, "tls-reload", "fsnotify",
		"cert reload strategy: fsnotify|sighup|off")
	fs.StringVar(&cfg.TLS.MinVersion, "tls-min-version", "1.2",
		"minimum TLS version: 1.2|1.3")
	fs.BoolVar(&cfg.TLS.SelfSigned, "tls-self-signed", false,
		"generate a self-signed cert when --tls-cert is empty (dev only)")
	var selfHosts, proxyTrust string
	fs.StringVar(&selfHosts, "tls-self-signed-hosts", "localhost,mta-bouncer.test",
		"SAN entries for self-signed cert (comma-separated)")
	fs.StringVar(&cfg.TLS.SelfSignedCache, "tls-self-signed-cache",
		defaultSelfSignedCache(), "directory for cached self-signed cert/key")
	fs.StringVar(&proxyTrust, "proxy-trust", "",
		"comma-separated CIDRs that may send PROXY protocol headers")
	fs.Int64Var(&cfg.MaxMessageBytes, "max-message-bytes", 25*1024*1024,
		"maximum DATA bytes accepted before 552")
	fs.StringVar(&cfg.HealthListen, "health-listen", ":8080",
		"HTTP listen address for /healthz (empty disables)")
	fs.StringVar(&cfg.LogFormat, "log-format", "json", "log format: json|text")
	fs.StringVar(&cfg.LogLevel, "log-level", "info", "log level")
	fs.IntVar(&cfg.ReadTimeoutSec, "read-timeout", 30, "SMTP read timeout (seconds)")
	fs.IntVar(&cfg.WriteTimeoutSec, "write-timeout", 30, "SMTP write timeout (seconds)")

	applyEnvDefaults(fs)

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	cfg.TLS.SelfSignedHosts = SplitCSV(selfHosts)
	cfg.ProxyTrust = SplitCSV(proxyTrust)

	// MTA_BOUNCER_LISTEN supplies additional listener specs if no
	// --listen flag was provided. Use ; to separate specs.
	if len(cfg.Listeners) == 0 {
		if env := os.Getenv("MTA_BOUNCER_LISTEN"); env != "" {
			for _, raw := range SplitListSemi(env) {
				spec, err := ParseListenerSpec(raw)
				if err != nil {
					return nil, fmt.Errorf("MTA_BOUNCER_LISTEN: %w", err)
				}
				cfg.Listeners = append(cfg.Listeners, spec)
			}
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyEnvDefaults overrides each flag's default with MTA_BOUNCER_<NAME>
// before fs.Parse runs, so --flag still wins over env, but env wins over
// the built-in default.
func applyEnvDefaults(fs *flag.FlagSet) {
	fs.VisitAll(func(f *flag.Flag) {
		envKey := "MTA_BOUNCER_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if envKey == "MTA_BOUNCER_LISTEN" {
			// Special-cased below in Parse (supports ; separator).
			return
		}
		v, ok := os.LookupEnv(envKey)
		if !ok {
			return
		}
		// Boolean flags accept 1/true/yes (case-insensitive).
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			b, err := strconv.ParseBool(v)
			if err != nil {
				// Lenient fallback for common literals.
				switch strings.ToLower(v) {
				case "yes", "on", "1":
					b = true
				case "no", "off", "0":
					b = false
				default:
					return
				}
			}
			_ = f.Value.Set(fmt.Sprintf("%t", b))
			return
		}
		_ = f.Value.Set(v)
	})
}

type boolFlag interface {
	flag.Value
	IsBoolFlag() bool
}

func defaultSelfSignedCache() string {
	if home, err := os.UserCacheDir(); err == nil {
		return home + "/mta-bouncer"
	}
	return "/var/cache/mta-bouncer"
}
