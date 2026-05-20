package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/flexphere/mta-bouncer/config"
	"github.com/flexphere/mta-bouncer/rules"
	"github.com/flexphere/mta-bouncer/smtpd"
	"github.com/flexphere/mta-bouncer/tlsutil"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "mta-bouncer:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Parse(args)
	if err != nil {
		return err
	}

	logger, err := newLogger(os.Stdout, cfg.LogFormat, cfg.LogLevel)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	logger.Info("mta-bouncer starting",
		slog.String("domain", cfg.Domain),
		slog.String("rules_file", cfg.RulesFile),
		slog.Int("listeners", len(cfg.Listeners)),
	)

	ruleSet, err := rules.LoadFromJSON(cfg.RulesFile)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	logger.Info("rules loaded",
		slog.Int("count", len(ruleSet.All())-1),
		slog.String("fallback", ruleSet.Fallback().Name),
	)

	loader, err := tlsutil.NewLoader(tlsutil.Options{
		CertPath:        cfg.TLS.CertPath,
		KeyPath:         cfg.TLS.KeyPath,
		ReloadStrategy:  cfg.TLS.ReloadStrategy,
		MinVersion:      cfg.TLS.MinVersion,
		SelfSigned:      cfg.TLS.SelfSigned,
		SelfSignedHosts: cfg.TLS.SelfSignedHosts,
		SelfSignedCache: cfg.TLS.SelfSignedCache,
		Logger:          logger,
	})
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	if loader != nil {
		if err := loader.Start(); err != nil {
			return fmt.Errorf("tls reload: %w", err)
		}
		defer loader.Stop()
	}

	srv := &smtpd.Server{
		Backend:      smtpd.New(ruleSet, logger),
		Listeners:    cfg.Listeners,
		TLSConfig:    loader.TLSConfig(),
		ProxyTrust:   cfg.ProxyTrust,
		Domain:       cfg.Domain,
		MaxMessage:   cfg.MaxMessageBytes,
		ReadTimeout:  time.Duration(cfg.ReadTimeoutSec) * time.Second,
		WriteTimeout: time.Duration(cfg.WriteTimeoutSec) * time.Second,
		Logger:       logger,
	}
	if err := srv.Start(); err != nil {
		return err
	}
	defer srv.Shutdown()

	health := &healthServer{
		addr:   cfg.HealthListen,
		ready:  func() bool { return true },
		logger: logger,
	}
	if addr, err := health.Start(); err != nil {
		return err
	} else if addr != "" {
		logger.Info("health server started", slog.String("addr", addr))
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = health.Stop(ctx)
	}()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	<-ctx.Done()

	logger.Info("shutdown signal received")
	return nil
}

// newLogger returns a *slog.Logger configured per format/level.
func newLogger(w io.Writer, format, level string) (*slog.Logger, error) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "", "info":
		lvl = slog.LevelInfo
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("unknown log level %q", level)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	switch strings.ToLower(format) {
	case "", "json":
		h = slog.NewJSONHandler(w, opts)
	case "text":
		h = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("unknown log format %q", format)
	}
	return slog.New(h), nil
}

// healthServer exposes /healthz (always 200) and /readyz (200 when
// ready() returns true). Disabled when addr is empty.
type healthServer struct {
	addr   string
	ready  func() bool
	logger *slog.Logger

	server *http.Server
	ln     net.Listener
}

func (h *healthServer) Start() (string, error) {
	if h.addr == "" {
		return "", nil
	}
	ln, err := net.Listen("tcp", h.addr)
	if err != nil {
		return "", fmt.Errorf("health listen %s: %w", h.addr, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if h.ready != nil && !h.ready() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintln(w, "ready")
	})
	h.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	h.ln = ln
	go func() {
		if err := h.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.logger.Error("health server stopped", slog.Any("err", err))
		}
	}()
	return ln.Addr().String(), nil
}

func (h *healthServer) Stop(ctx context.Context) error {
	if h.server == nil {
		return nil
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return h.server.Shutdown(shutdownCtx)
}
