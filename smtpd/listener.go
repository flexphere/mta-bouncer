package smtpd

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/flexphere/mta-bouncer/config"
	pp "github.com/flexphere/mta-bouncer/proxyproto"
)

// Server orchestrates one or more SMTP listeners that share the same
// rule-driven backend.
type Server struct {
	Backend      *Backend
	Listeners    []config.ListenerSpec
	TLSConfig    *tls.Config
	ProxyTrust   []string
	Domain       string
	MaxMessage   int64
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	Logger       *slog.Logger

	mu      sync.Mutex
	smtpSrv []*smtp.Server
	nets    []net.Listener
}

// Start binds each ListenerSpec and begins serving. Returns the first
// bind error if any; on success the caller should call Shutdown for
// graceful stop.
func (s *Server) Start() error {
	for _, spec := range s.Listeners {
		if err := s.startOne(spec); err != nil {
			s.shutdownLocked()
			return err
		}
	}
	return nil
}

func (s *Server) startOne(spec config.ListenerSpec) error {
	srv := smtp.NewServer(s.Backend)
	srv.Domain = s.Domain
	srv.MaxMessageBytes = s.MaxMessage
	srv.AllowInsecureAuth = true
	srv.ReadTimeout = s.ReadTimeout
	srv.WriteTimeout = s.WriteTimeout
	srv.EnableSMTPUTF8 = true
	srv.EnableREQUIRETLS = false
	if s.TLSConfig != nil {
		srv.TLSConfig = s.TLSConfig
	}

	var ln net.Listener
	var err error
	switch spec.Mode {
	case config.ModePlain, config.ModeStartTLS:
		ln, err = net.Listen("tcp", spec.Addr)
	case config.ModeTLS:
		if s.TLSConfig == nil {
			return fmt.Errorf("listener %s: implicit TLS requires a TLS config", spec.Addr)
		}
		ln, err = tls.Listen("tcp", spec.Addr, s.TLSConfig)
	default:
		return fmt.Errorf("listener %s: unknown mode", spec.Addr)
	}
	if err != nil {
		return fmt.Errorf("listen %s: %w", spec.Addr, err)
	}

	if spec.Proxy {
		ln, err = pp.Wrap(ln, pp.ModeRequire, s.ProxyTrust)
		if err != nil {
			ln.Close()
			return fmt.Errorf("listener %s proxy wrap: %w", spec.Addr, err)
		}
	} else if len(s.ProxyTrust) > 0 {
		ln, err = pp.Wrap(ln, pp.ModeUse, s.ProxyTrust)
		if err != nil {
			ln.Close()
			return fmt.Errorf("listener %s proxy wrap: %w", spec.Addr, err)
		}
	}

	s.mu.Lock()
	s.smtpSrv = append(s.smtpSrv, srv)
	s.nets = append(s.nets, ln)
	s.mu.Unlock()

	s.Logger.Info("smtp listener started",
		slog.String("addr", ln.Addr().String()),
		slog.String("mode", spec.Mode.String()),
		slog.Bool("proxy_protocol", spec.Proxy),
	)

	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			s.Logger.Error("smtp listener stopped",
				slog.String("addr", spec.Addr),
				slog.Any("err", err))
		}
	}()
	return nil
}

// Shutdown closes every listener.
func (s *Server) Shutdown() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shutdownLocked()
}

func (s *Server) shutdownLocked() {
	for _, srv := range s.smtpSrv {
		_ = srv.Close()
	}
	for _, ln := range s.nets {
		_ = ln.Close()
	}
	s.smtpSrv = nil
	s.nets = nil
}
