// Package tlsutil builds the *tls.Config used by SMTP listeners.
//
// Certificate sourcing has two paths:
//
//  1. File-backed: --tls-cert / --tls-key are loaded and (optionally)
//     hot-reloaded on file change (fsnotify) or SIGHUP. This is the
//     production path; pair with cert-manager, Vault, certbot, etc.
//
//  2. Self-signed: generate an ephemeral cert at startup and cache it
//     under --tls-self-signed-cache. Intended for local development.
//     Clients must trust the printed fingerprint or skip verification.
//
// Both paths expose a tls.Config whose GetCertificate returns the
// current cert, so reloads are zero-downtime.
package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Loader holds the active certificate and the reload machinery.
type Loader struct {
	cert atomic.Pointer[tls.Certificate]

	minVersion uint16

	// for file-backed reloads
	certPath, keyPath string
	reloadStrategy    string // "fsnotify" | "sighup" | "off"
	logger            *slog.Logger
	stop              chan struct{}
	stopOnce          sync.Once
}

// Source identifies where the loader gets its certificate from.
type Source int

const (
	SourceFile Source = iota
	SourceSelfSigned
	SourceNone
)

// Options configures Loader construction.
type Options struct {
	CertPath        string
	KeyPath         string
	ReloadStrategy  string // "fsnotify" | "sighup" | "off"
	MinVersion      string // "1.2" | "1.3"
	SelfSigned      bool
	SelfSignedHosts []string
	SelfSignedCache string
	Logger          *slog.Logger
}

// NewLoader builds a Loader. When opts.CertPath != "" the file path is
// used; otherwise if opts.SelfSigned is true a self-signed cert is
// generated/cached. If neither is configured returns (nil, nil).
func NewLoader(opts Options) (*Loader, error) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	min, err := parseMinVersion(opts.MinVersion)
	if err != nil {
		return nil, err
	}
	l := &Loader{
		minVersion:     min,
		certPath:       opts.CertPath,
		keyPath:        opts.KeyPath,
		reloadStrategy: strings.ToLower(opts.ReloadStrategy),
		logger:         logger,
		stop:           make(chan struct{}),
	}

	switch {
	case opts.CertPath != "" && opts.KeyPath != "":
		cert, err := tls.LoadX509KeyPair(opts.CertPath, opts.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("load cert pair: %w", err)
		}
		l.cert.Store(&cert)
		logCertInfo(logger, &cert, "file")
	case opts.SelfSigned:
		cert, err := loadOrGenSelfSigned(opts.SelfSignedHosts, opts.SelfSignedCache)
		if err != nil {
			return nil, fmt.Errorf("self-signed cert: %w", err)
		}
		l.cert.Store(&cert)
		logCertInfo(logger, &cert, "self-signed")
	default:
		return nil, nil
	}

	return l, nil
}

// Source returns where the current certificate came from.
func (l *Loader) Source() Source {
	if l == nil {
		return SourceNone
	}
	if l.certPath != "" {
		return SourceFile
	}
	return SourceSelfSigned
}

// TLSConfig returns a *tls.Config wired to the loader.
func (l *Loader) TLSConfig() *tls.Config {
	if l == nil {
		return nil
	}
	return &tls.Config{
		MinVersion: l.minVersion,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := l.cert.Load()
			if c == nil {
				return nil, errors.New("no certificate loaded")
			}
			return c, nil
		},
	}
}

// Start spins up the reload watcher (if configured for file source).
// Cancel by calling Stop.
func (l *Loader) Start() error {
	if l == nil || l.Source() != SourceFile {
		return nil
	}
	switch l.reloadStrategy {
	case "off", "":
		return nil
	case "fsnotify":
		return l.startFsnotify()
	case "sighup":
		go l.runSIGHUP()
		return nil
	}
	return fmt.Errorf("unknown reload strategy %q", l.reloadStrategy)
}

// Stop terminates any reload watcher.
func (l *Loader) Stop() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() { close(l.stop) })
}

func (l *Loader) startFsnotify() error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("fsnotify: %w", err)
	}
	// Watch the *directories* containing the cert/key. cert-manager and
	// Kubernetes Secret mounts use atomic symlink swaps, so watching the
	// file directly often misses the replacement event.
	dirs := uniqueDirs(l.certPath, l.keyPath)
	for _, d := range dirs {
		if err := w.Add(d); err != nil {
			_ = w.Close()
			return fmt.Errorf("watch %s: %w", d, err)
		}
	}
	go func() {
		defer w.Close()
		debounce := time.NewTimer(time.Hour)
		debounce.Stop()
		for {
			select {
			case <-l.stop:
				return
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if !relevantEvent(ev, l.certPath, l.keyPath) {
					continue
				}
				debounce.Reset(250 * time.Millisecond)
			case err, ok := <-w.Errors:
				if !ok {
					return
				}
				l.logger.Warn("tls watcher error", slog.Any("err", err))
			case <-debounce.C:
				if err := l.Reload(); err != nil {
					l.logger.Warn("tls reload failed", slog.Any("err", err))
				}
			}
		}
	}()
	return nil
}

func (l *Loader) runSIGHUP() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)
	for {
		select {
		case <-l.stop:
			return
		case <-ch:
			if err := l.Reload(); err != nil {
				l.logger.Warn("tls reload failed (SIGHUP)", slog.Any("err", err))
			}
		}
	}
}

// Reload re-reads the cert/key from disk. Safe to call concurrently.
func (l *Loader) Reload() error {
	if l.Source() != SourceFile {
		return errors.New("reload only supported for file source")
	}
	cert, err := tls.LoadX509KeyPair(l.certPath, l.keyPath)
	if err != nil {
		return err
	}
	l.cert.Store(&cert)
	logCertInfo(l.logger, &cert, "reload")
	return nil
}

// Fingerprint returns the SHA256 hex of the active leaf certificate.
func (l *Loader) Fingerprint() string {
	c := l.cert.Load()
	if c == nil || len(c.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}

func parseMinVersion(s string) (uint16, error) {
	switch strings.TrimSpace(s) {
	case "", "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	}
	return 0, fmt.Errorf("unsupported TLS min version %q", s)
}

func uniqueDirs(paths ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		d := filepath.Dir(p)
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func relevantEvent(ev fsnotify.Event, targets ...string) bool {
	for _, t := range targets {
		if filepath.Clean(ev.Name) == filepath.Clean(t) ||
			filepath.Base(ev.Name) == filepath.Base(t) {
			if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove) != 0 {
				return true
			}
		}
	}
	return false
}

func logCertInfo(logger *slog.Logger, cert *tls.Certificate, origin string) {
	if cert == nil || len(cert.Certificate) == 0 {
		return
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return
	}
	sum := sha256.Sum256(cert.Certificate[0])
	logger.Info("tls certificate loaded",
		slog.String("origin", origin),
		slog.String("subject", leaf.Subject.String()),
		slog.Any("dns_names", leaf.DNSNames),
		slog.Time("not_after", leaf.NotAfter),
		slog.String("sha256", hex.EncodeToString(sum[:])),
	)
}

// loadOrGenSelfSigned returns a cert from cacheDir if present and still
// valid, otherwise generates a new one and writes it to cacheDir.
func loadOrGenSelfSigned(hosts []string, cacheDir string) (tls.Certificate, error) {
	if len(hosts) == 0 {
		hosts = []string{"localhost"}
	}
	if cacheDir != "" {
		_ = os.MkdirAll(cacheDir, 0o700)
	}
	certPath := filepath.Join(cacheDir, "self-signed.crt")
	keyPath := filepath.Join(cacheDir, "self-signed.key")
	if cacheDir != "" {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil &&
				time.Now().Before(leaf.NotAfter.Add(-24*time.Hour)) &&
				sameHosts(leaf, hosts) {
				return c, nil
			}
		}
	}
	cert, certPEM, keyPEM, err := genSelfSigned(hosts)
	if err != nil {
		return tls.Certificate{}, err
	}
	if cacheDir != "" {
		if err := os.WriteFile(certPath, certPEM, 0o644); err == nil {
			_ = os.WriteFile(keyPath, keyPEM, 0o600)
		}
	}
	return cert, nil
}

func sameHosts(c *x509.Certificate, hosts []string) bool {
	have := map[string]bool{}
	for _, n := range c.DNSNames {
		have[n] = true
	}
	for _, ip := range c.IPAddresses {
		have[ip.String()] = true
	}
	for _, h := range hosts {
		if !have[h] {
			return false
		}
	}
	return true
}

func genSelfSigned(hosts []string) (tls.Certificate, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "mta-bouncer self-signed"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	return cert, certPEM, keyPEM, nil
}
