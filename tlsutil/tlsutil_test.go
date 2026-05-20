package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestSelfSignedGeneratesAndCaches(t *testing.T) {
	dir := t.TempDir()

	l, err := NewLoader(Options{
		SelfSigned:      true,
		SelfSignedHosts: []string{"localhost", "127.0.0.1", "mta-bouncer.test"},
		SelfSignedCache: dir,
		MinVersion:      "1.2",
		Logger:          discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	if l.Source() != SourceSelfSigned {
		t.Fatalf("Source = %v, want SelfSigned", l.Source())
	}
	if l.Fingerprint() == "" {
		t.Error("expected non-empty fingerprint")
	}
	// Cached files should exist.
	for _, base := range []string{"self-signed.crt", "self-signed.key"} {
		if _, err := os.Stat(filepath.Join(dir, base)); err != nil {
			t.Errorf("expected %s to exist: %v", base, err)
		}
	}

	// Second NewLoader against the same cache must reuse the same cert.
	l2, err := NewLoader(Options{
		SelfSigned:      true,
		SelfSignedHosts: []string{"localhost", "127.0.0.1", "mta-bouncer.test"},
		SelfSignedCache: dir,
		Logger:          discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewLoader 2: %v", err)
	}
	if l.Fingerprint() != l2.Fingerprint() {
		t.Error("cached cert should yield identical fingerprint")
	}
}

func TestSelfSignedTLSConfigServesValidLeaf(t *testing.T) {
	l, err := NewLoader(Options{
		SelfSigned:      true,
		SelfSignedHosts: []string{"localhost"},
		SelfSignedCache: t.TempDir(),
		Logger:          discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	cfg := l.TLSConfig()
	if cfg == nil {
		t.Fatal("TLSConfig returned nil")
	}
	cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if leaf.NotAfter.Before(time.Now()) {
		t.Error("leaf already expired")
	}
}

func TestFileBackedReload(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	// Write initial cert/key.
	_, certPEM, keyPEM, err := genSelfSigned([]string{"first.test"})
	if err != nil {
		t.Fatalf("gen v1: %v", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	l, err := NewLoader(Options{
		CertPath:       certPath,
		KeyPath:        keyPath,
		ReloadStrategy: "off",
		Logger:         discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	if l.Source() != SourceFile {
		t.Fatalf("Source = %v, want File", l.Source())
	}
	fp1 := l.Fingerprint()
	if fp1 == "" {
		t.Fatal("empty fingerprint")
	}

	// Replace cert and reload manually.
	_, certPEM2, keyPEM2, err := genSelfSigned([]string{"second.test"})
	if err != nil {
		t.Fatalf("gen v2: %v", err)
	}
	if err := os.WriteFile(certPath, certPEM2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	fp2 := l.Fingerprint()
	if fp1 == fp2 {
		t.Errorf("expected new fingerprint after reload, got same %s", fp2)
	}
}

func TestNewLoaderReturnsNilWhenUnconfigured(t *testing.T) {
	l, err := NewLoader(Options{Logger: discardLogger()})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if l != nil {
		t.Errorf("expected nil loader, got %+v", l)
	}
}
