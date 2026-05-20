package config

import (
	"reflect"
	"testing"
)

func TestParseListenerSpec(t *testing.T) {
	cases := []struct {
		in      string
		want    ListenerSpec
		wantErr bool
	}{
		{":2525,plain", ListenerSpec{Addr: ":2525", Mode: ModePlain}, false},
		{":2525,starttls", ListenerSpec{Addr: ":2525", Mode: ModeStartTLS}, false},
		{":465,tls", ListenerSpec{Addr: ":465", Mode: ModeTLS}, false},
		{":587,starttls,proxy", ListenerSpec{Addr: ":587", Mode: ModeStartTLS, Proxy: true}, false},
		{" 0.0.0.0:25 , STARTTLS , Proxy ", ListenerSpec{Addr: "0.0.0.0:25", Mode: ModeStartTLS, Proxy: true}, false},
		{":2525", ListenerSpec{}, true},
		{":2525,bogus", ListenerSpec{}, true},
		{":2525,plain,other", ListenerSpec{}, true},
		{",plain", ListenerSpec{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ParseListenerSpec(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSplitCSV(t *testing.T) {
	cases := map[string][]string{
		"":             nil,
		"a":            {"a"},
		"a,b,c":        {"a", "b", "c"},
		" a , b , c ":  {"a", "b", "c"},
		"a,,b":         {"a", "b"},
	}
	for in, want := range cases {
		got := SplitCSV(in)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SplitCSV(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestParse_RequiresListener(t *testing.T) {
	t.Setenv("MTA_BOUNCER_LISTEN", "")
	_, err := Parse([]string{"--rules-file=/dev/null"})
	if err == nil {
		t.Fatal("expected error when no listener provided")
	}
}

func TestParse_RequiresRulesFile(t *testing.T) {
	t.Setenv("MTA_BOUNCER_LISTEN", "")
	_, err := Parse([]string{"--listen=:2525,plain"})
	if err == nil {
		t.Fatal("expected error when no rules file provided")
	}
}

func TestParse_CLIFlags(t *testing.T) {
	cfg, err := Parse([]string{
		"--listen=:2525,plain",
		"--listen=:465,tls",
		"--rules-file=/tmp/rules.json",
		"--tls-self-signed",
		"--tls-self-signed-hosts=a.test,b.test",
		"--proxy-trust=10.0.0.0/8,172.16.0.0/12",
		"--max-message-bytes=1024",
		"--log-format=text",
		"--log-level=debug",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Listeners) != 2 {
		t.Fatalf("Listeners=%d, want 2", len(cfg.Listeners))
	}
	if cfg.Listeners[1].Mode != ModeTLS {
		t.Errorf("Listener[1].Mode = %v", cfg.Listeners[1].Mode)
	}
	if !cfg.TLS.SelfSigned {
		t.Error("expected SelfSigned true")
	}
	if !reflect.DeepEqual(cfg.TLS.SelfSignedHosts, []string{"a.test", "b.test"}) {
		t.Errorf("SelfSignedHosts = %v", cfg.TLS.SelfSignedHosts)
	}
	if !reflect.DeepEqual(cfg.ProxyTrust, []string{"10.0.0.0/8", "172.16.0.0/12"}) {
		t.Errorf("ProxyTrust = %v", cfg.ProxyTrust)
	}
	if cfg.MaxMessageBytes != 1024 {
		t.Errorf("MaxMessageBytes = %d", cfg.MaxMessageBytes)
	}
}

func TestParse_EnvOverridesDefaults(t *testing.T) {
	t.Setenv("MTA_BOUNCER_LISTEN", ":2525,plain;:465,tls")
	t.Setenv("MTA_BOUNCER_RULES_FILE", "/tmp/rules.json")
	t.Setenv("MTA_BOUNCER_TLS_SELF_SIGNED", "1")
	t.Setenv("MTA_BOUNCER_LOG_FORMAT", "text")

	cfg, err := Parse(nil)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Listeners) != 2 {
		t.Errorf("Listeners = %d, want 2", len(cfg.Listeners))
	}
	if !cfg.TLS.SelfSigned {
		t.Error("env should have enabled SelfSigned")
	}
	if cfg.LogFormat != "text" {
		t.Errorf("LogFormat = %q", cfg.LogFormat)
	}
}

func TestValidate_TLSRequiresCertOrSelfSigned(t *testing.T) {
	cfg := &Config{
		RulesFile: "/tmp/rules.json",
		Listeners: []ListenerSpec{{Addr: ":2525", Mode: ModeStartTLS}},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for TLS listener without cert")
	}

	cfg.TLS.SelfSigned = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("self-signed alone should validate: %v", err)
	}
}

func TestValidate_CertKeyMustComeTogether(t *testing.T) {
	cfg := &Config{
		RulesFile: "/tmp/rules.json",
		Listeners: []ListenerSpec{{Addr: ":2525", Mode: ModeStartTLS}},
		TLS: TLSConfig{
			CertPath: "/tmp/cert",
		},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when cert provided without key")
	}
}
