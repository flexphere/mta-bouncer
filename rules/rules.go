// Package rules defines the bounce rule engine for mta-bouncer.
//
// Rules are loaded from a user-supplied JSON file (see LoadFromJSON).
// The engine itself is intentionally generic: it has no knowledge of
// any particular bounce-parsing system. Domain-specific rule
// catalogues live in separate projects (e.g. mta-bouncer-bluage).
package rules

import (
	"fmt"
	"strings"
)

// Phase indicates when the rule's response should be emitted.
type Phase int

const (
	// PhaseRCPT emits the response during the RCPT TO command.
	PhaseRCPT Phase = iota
	// PhaseDATA accepts RCPT but emits the response after the message
	// body is received (used to simulate post-DATA failures like
	// oversize).
	PhaseDATA
)

func (p Phase) String() string {
	switch p {
	case PhaseRCPT:
		return "rcpt"
	case PhaseDATA:
		return "data"
	}
	return "unknown"
}

// ParsePhase converts a textual phase into the enum.
func ParsePhase(s string) (Phase, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "rcpt":
		return PhaseRCPT, nil
	case "data":
		return PhaseDATA, nil
	}
	return 0, fmt.Errorf("unknown phase %q (want rcpt|data)", s)
}

// Match describes how a Rule selects recipients. Only LocalPart is
// supported today; the struct is left open for future extensions
// (regex, full address, domain) without breaking the JSON schema.
type Match struct {
	LocalPart string
}

// Response is the SMTP response to emit. Message may contain the
// placeholder "{addr}" which is substituted with "<rcpt>" at render
// time. Multi-line responses are expressed by embedding "\n" in
// Message — go-smtp turns each line into a proper continuation.
type Response struct {
	Code     int
	Enhanced string
	Message  string
}

// Rule pairs a match with a response and a delivery phase.
type Rule struct {
	Name     string
	Match    Match
	Phase    Phase
	Response Response
}

// IsSuccess returns true when the rule represents an accepted delivery
// (any 2xx code).
func (r *Rule) IsSuccess() bool {
	return r.Response.Code/100 == 2
}

// RenderMessage substitutes "{addr}" placeholders with the recipient.
func (r *Rule) RenderMessage(rcpt string) string {
	if !strings.Contains(r.Response.Message, "{addr}") {
		return r.Response.Message
	}
	return strings.ReplaceAll(r.Response.Message, "{addr}", "<"+rcpt+">")
}

// RuleSet holds a slice of rules indexed by local part, plus the
// fallback used when no rule matches.
type RuleSet struct {
	rules       []Rule
	byLocalPart map[string]*Rule
	fallback    *Rule
}

// NewRuleSet builds a RuleSet from explicit rules plus an explicit
// fallback. fallback must be non-nil and is used when Lookup finds no
// per-local-part match.
func NewRuleSet(rules []Rule, fallback Rule) (*RuleSet, error) {
	rs := &RuleSet{
		byLocalPart: make(map[string]*Rule),
	}
	rs.rules = append(rs.rules, rules...)
	for i := range rs.rules {
		r := &rs.rules[i]
		if err := validateRule(r); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		key := strings.ToLower(strings.TrimSpace(r.Match.LocalPart))
		if key == "" {
			return nil, fmt.Errorf("rule %q: match.local_part is required", r.Name)
		}
		if _, dup := rs.byLocalPart[key]; dup {
			return nil, fmt.Errorf("duplicate match.local_part %q (rule %q)", key, r.Name)
		}
		rs.byLocalPart[key] = r
	}

	rs.rules = append(rs.rules, fallback)
	rs.fallback = &rs.rules[len(rs.rules)-1]
	if err := validateRule(rs.fallback); err != nil {
		return nil, fmt.Errorf("fallback: %w", err)
	}
	return rs, nil
}

// Lookup returns the rule that matches the recipient. The match key is
// the lower-cased local-part with any "+tag" suffix stripped. If no
// rule matches, the fallback is returned.
func (rs *RuleSet) Lookup(rcpt string) *Rule {
	key := extractLocalPart(rcpt)
	if r, ok := rs.byLocalPart[key]; ok {
		return r
	}
	return rs.fallback
}

// All returns every rule including the fallback (last).
func (rs *RuleSet) All() []Rule {
	return rs.rules
}

// Fallback returns the configured fallback rule.
func (rs *RuleSet) Fallback() *Rule {
	return rs.fallback
}

func validateRule(r *Rule) error {
	if r.Name == "" {
		return fmt.Errorf("name is required")
	}
	if r.Response.Code < 200 || r.Response.Code > 599 {
		return fmt.Errorf("response.code %d out of range", r.Response.Code)
	}
	if r.Phase == PhaseDATA && r.IsSuccess() {
		return fmt.Errorf("phase=data with a 2xx response is not meaningful")
	}
	return nil
}

func extractLocalPart(addr string) string {
	addr = strings.TrimSpace(addr)
	addr = strings.TrimPrefix(addr, "<")
	addr = strings.TrimSuffix(addr, ">")
	at := strings.LastIndex(addr, "@")
	var local string
	if at < 0 {
		local = addr
	} else {
		local = addr[:at]
	}
	local = strings.ToLower(local)
	if plus := strings.Index(local, "+"); plus >= 0 {
		local = local[:plus]
	}
	return local
}
