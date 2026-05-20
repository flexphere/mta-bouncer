package rules

import (
	"testing"
)

func TestExtractLocalPart(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"notfound@example.com", "notfound"},
		{"Notfound@example.com", "notfound"},
		{"NotFound+tag@example.com", "notfound"},
		{"<notfound@example.com>", "notfound"},
		{"   spam@x.test  ", "spam"},
		{"noatsign", "noatsign"},
		{"", ""},
		{"a+b+c@x", "a"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			if got := extractLocalPart(tc.in); got != tc.want {
				t.Errorf("extractLocalPart(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRuleIsSuccess(t *testing.T) {
	cases := map[int]bool{
		250: true,
		220: true,
		299: true,
		421: false,
		550: false,
		554: false,
	}
	for code, want := range cases {
		r := &Rule{Response: Response{Code: code}}
		if got := r.IsSuccess(); got != want {
			t.Errorf("code %d IsSuccess = %v, want %v", code, got, want)
		}
	}
}

func TestRuleRenderMessage(t *testing.T) {
	r := &Rule{Response: Response{Message: "{addr}: User unknown"}}
	if got := r.RenderMessage("foo@bar.test"); got != "<foo@bar.test>: User unknown" {
		t.Errorf("RenderMessage = %q", got)
	}
	r2 := &Rule{Response: Response{Message: "no placeholder"}}
	if got := r2.RenderMessage("x@y"); got != "no placeholder" {
		t.Errorf("RenderMessage without placeholder = %q", got)
	}
}

func TestParsePhase(t *testing.T) {
	cases := map[string]Phase{
		"":     PhaseRCPT,
		"rcpt": PhaseRCPT,
		"RCPT": PhaseRCPT,
		"data": PhaseDATA,
		"DATA": PhaseDATA,
	}
	for in, want := range cases {
		got, err := ParsePhase(in)
		if err != nil {
			t.Errorf("ParsePhase(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParsePhase(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := ParsePhase("garbage"); err == nil {
		t.Error("expected error for unknown phase")
	}
}
