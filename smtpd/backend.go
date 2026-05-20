// Package smtpd wires the bounce rule engine into an emersion/go-smtp
// backend. The backend translates RCPT TO/DATA events into the SMTP
// responses dictated by the loaded RuleSet.
package smtpd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/emersion/go-smtp"

	"github.com/flexphere/mta-bouncer/rules"
)

// Backend implements smtp.Backend backed by a rules.RuleSet.
type Backend struct {
	Rules  *rules.RuleSet
	Logger *slog.Logger
}

// New builds a Backend with the given rule set. If logger is nil a
// no-op slog discard handler is used.
func New(rs *rules.RuleSet, logger *slog.Logger) *Backend {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Backend{Rules: rs, Logger: logger}
}

// NewSession implements smtp.Backend.
func (b *Backend) NewSession(c *smtp.Conn) (smtp.Session, error) {
	id := newSessionID()
	return &session{
		id:      id,
		backend: b,
		conn:    c,
		logger: b.Logger.With(
			slog.String("session_id", id),
			slog.String("remote_addr", c.Conn().RemoteAddr().String()),
		),
	}, nil
}

// session is the per-connection state.
type session struct {
	id      string
	backend *Backend
	conn    *smtp.Conn

	logger *slog.Logger

	mailFrom string
	// deferredRules holds rules whose Phase == PhaseDATA, keyed by the
	// accepted recipient address. The first one is applied after DATA.
	deferredRules []deferredRule
}

type deferredRule struct {
	Rcpt string
	Rule *rules.Rule
}

func (s *session) Reset() {
	s.mailFrom = ""
	s.deferredRules = nil
}

func (s *session) Logout() error {
	s.logger.Debug("session logout")
	return nil
}

func (s *session) Mail(from string, _ *smtp.MailOptions) error {
	s.mailFrom = from
	s.logger.Info("mail from", slog.String("from", from))
	return nil
}

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	rule := s.backend.Rules.Lookup(to)
	if rule == nil {
		// Should never happen for the default ruleset (always has fallback).
		s.logger.Warn("no rule matched and no fallback configured",
			slog.String("rcpt", to))
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 0, 0},
			Message:      "no rule matched",
		}
	}

	logAttrs := []any{
		slog.String("phase", "rcpt"),
		slog.String("rcpt", to),
		slog.String("rule", rule.Name),
		slog.Int("code", rule.Response.Code),
	}

	switch {
	case rule.IsSuccess():
		s.logger.Info("rcpt accepted", logAttrs...)
		return nil
	case rule.Phase == rules.PhaseDATA:
		// Accept for now; apply rule after DATA completes.
		s.deferredRules = append(s.deferredRules, deferredRule{Rcpt: to, Rule: rule})
		s.logger.Info("rcpt accepted, response deferred to DATA", logAttrs...)
		return nil
	default:
		err := smtpErrorFromRule(rule, to)
		s.logger.Info("rcpt rejected", append(logAttrs,
			slog.String("response", rule.RenderMessage(to)))...)
		return err
	}
}

func (s *session) Data(r io.Reader) error {
	// Drain the body even if we plan to reject — go-smtp requires it.
	n, err := io.Copy(io.Discard, r)
	if err != nil && !errors.Is(err, io.EOF) {
		// ErrDataTooLarge surfaces here if MaxMessageBytes is hit.
		var smtpErr *smtp.SMTPError
		if errors.As(err, &smtpErr) {
			s.logger.Info("data rejected by size limit",
				slog.Int64("bytes_read", n),
				slog.Int("code", smtpErr.Code),
				slog.String("message", smtpErr.Message))
			return smtpErr
		}
		s.logger.Error("data read error", slog.Any("err", err))
		return err
	}

	if len(s.deferredRules) > 0 {
		dr := s.deferredRules[0]
		s.logger.Info("data rejected by deferred rule",
			slog.String("phase", "data"),
			slog.String("rcpt", dr.Rcpt),
			slog.String("rule", dr.Rule.Name),
			slog.Int("code", dr.Rule.Response.Code),
			slog.Int64("bytes_read", n))
		return smtpErrorFromRule(dr.Rule, dr.Rcpt)
	}

	queueID := newQueueID()
	s.logger.Info("data accepted",
		slog.String("phase", "data"),
		slog.Int64("bytes_read", n),
		slog.String("queue_id", queueID))
	// Override the default 250 message so it includes a queue ID, mirroring
	// real MTAs ("250 2.0.0 Ok: queued as <id>").
	return &smtp.SMTPError{
		Code:         250,
		EnhancedCode: smtp.EnhancedCode{2, 0, 0},
		Message:      fmt.Sprintf("Ok: queued as %s", queueID),
	}
}

func smtpErrorFromRule(r *rules.Rule, rcpt string) *smtp.SMTPError {
	return &smtp.SMTPError{
		Code:         r.Response.Code,
		EnhancedCode: parseEnhanced(r.Response.Enhanced),
		Message:      r.RenderMessage(rcpt),
	}
}

func parseEnhanced(s string) smtp.EnhancedCode {
	if s == "" {
		return smtp.EnhancedCodeNotSet
	}
	var ec smtp.EnhancedCode
	parts := strings.SplitN(s, ".", 3)
	if len(parts) != 3 {
		return smtp.EnhancedCodeNotSet
	}
	for i, p := range parts {
		v := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return smtp.EnhancedCodeNotSet
			}
			v = v*10 + int(c-'0')
		}
		ec[i] = v
	}
	return ec
}

func newSessionID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func newQueueID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return strings.ToUpper(hex.EncodeToString(b[:]))
}
