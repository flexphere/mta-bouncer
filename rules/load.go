package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// jsonRule mirrors the user-facing JSON schema for a single rule.
type jsonRule struct {
	Name     string `json:"name"`
	Match    struct {
		LocalPart string `json:"local_part"`
	} `json:"match"`
	Phase    string `json:"phase,omitempty"`
	Response struct {
		Code     int    `json:"code"`
		Enhanced string `json:"enhanced_code,omitempty"`
		Message  string `json:"message"`
	} `json:"response"`
}

// jsonFile is the top-level JSON structure mta-bouncer expects.
type jsonFile struct {
	Rules    []jsonRule `json:"rules"`
	Fallback *jsonRule  `json:"fallback"`
}

// LoadFromJSON reads a rules file from disk and returns a RuleSet.
//
// Schema:
//
//	{
//	  "rules": [
//	    {
//	      "name": "notfound",
//	      "match": { "local_part": "notfound" },
//	      "phase": "rcpt",            // optional, default "rcpt"
//	      "response": {
//	        "code": 550,
//	        "enhanced_code": "5.1.1",  // optional
//	        "message": "{addr}: User unknown"
//	      }
//	    }
//	  ],
//	  "fallback": { "name": "success", "response": { "code": 250, "message": "Ok" } }
//	}
//
// The fallback is required. Local parts are case-insensitive and
// matched after stripping any "+tag" suffix.
func LoadFromJSON(path string) (*RuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules file: %w", err)
	}
	return ParseJSON(data)
}

// ParseJSON parses a rules document from bytes (useful for tests and
// embedded defaults). See LoadFromJSON for schema documentation.
func ParseJSON(data []byte) (*RuleSet, error) {
	var doc jsonFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse rules JSON: %w", err)
	}
	if doc.Fallback == nil {
		return nil, fmt.Errorf("rules JSON: fallback is required")
	}

	rules := make([]Rule, 0, len(doc.Rules))
	for i, jr := range doc.Rules {
		r, err := convertRule(jr)
		if err != nil {
			return nil, fmt.Errorf("rules[%d] (%q): %w", i, jr.Name, err)
		}
		rules = append(rules, r)
	}
	fb, err := convertRule(*doc.Fallback)
	if err != nil {
		return nil, fmt.Errorf("fallback (%q): %w", doc.Fallback.Name, err)
	}
	// Fallback's local_part is ignored (it always matches the empty
	// rest). Force it through Lookup's "fallback" path.
	fb.Match.LocalPart = ""
	return newRuleSetWithFallback(rules, fb)
}

// newRuleSetWithFallback differs from NewRuleSet in that the fallback's
// (empty) local_part isn't required to be non-empty.
func newRuleSetWithFallback(rules []Rule, fallback Rule) (*RuleSet, error) {
	rs := &RuleSet{byLocalPart: make(map[string]*Rule)}
	rs.rules = append(rs.rules, rules...)
	for i := range rs.rules {
		r := &rs.rules[i]
		if err := validateRule(r); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		key := normalizeLocalPart(r.Match.LocalPart)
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

func convertRule(jr jsonRule) (Rule, error) {
	phase, err := ParsePhase(jr.Phase)
	if err != nil {
		return Rule{}, err
	}
	return Rule{
		Name:  jr.Name,
		Match: Match{LocalPart: jr.Match.LocalPart},
		Phase: phase,
		Response: Response{
			Code:     jr.Response.Code,
			Enhanced: jr.Response.Enhanced,
			Message:  jr.Response.Message,
		},
	}, nil
}

func normalizeLocalPart(s string) string {
	// Matches the case/+tag normalization done at lookup time.
	return extractLocalPart(s)
}

