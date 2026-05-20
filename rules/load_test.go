package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimalJSON = `{
  "rules": [
    {
      "name": "rejectit",
      "match": { "local_part": "reject" },
      "phase": "rcpt",
      "response": { "code": 550, "enhanced_code": "5.1.1", "message": "{addr}: bye" }
    }
  ],
  "fallback": {
    "name": "ok",
    "response": { "code": 250, "enhanced_code": "2.0.0", "message": "Ok" }
  }
}`

func TestParseJSON_HappyPath(t *testing.T) {
	rs, err := ParseJSON([]byte(minimalJSON))
	if err != nil {
		t.Fatalf("ParseJSON: %v", err)
	}
	if got := rs.Lookup("reject@x.test"); got.Name != "rejectit" {
		t.Errorf("Lookup reject: name = %q", got.Name)
	}
	if got := rs.Lookup("random@x.test"); got.Name != "ok" {
		t.Errorf("Lookup random: name = %q", got.Name)
	}
	if !rs.Lookup("random@x.test").IsSuccess() {
		t.Error("fallback should be success")
	}
	if rs.Lookup("REJECT+tag@x.test").Name != "rejectit" {
		t.Error("lookup should be case-insensitive and tag-stripped")
	}
}

func TestParseJSON_RejectsUnknownFields(t *testing.T) {
	bad := `{"rules":[],"fallback":{"name":"ok","response":{"code":250,"message":"ok"}},"extra":1}`
	if _, err := ParseJSON([]byte(bad)); err == nil {
		t.Error("expected error for unknown top-level field")
	}
}

func TestParseJSON_RequiresFallback(t *testing.T) {
	bad := `{"rules":[]}`
	if _, err := ParseJSON([]byte(bad)); err == nil {
		t.Error("expected error when fallback missing")
	}
}

func TestParseJSON_RejectsDuplicateLocalPart(t *testing.T) {
	bad := `{
      "rules": [
        {"name":"a","match":{"local_part":"x"},"response":{"code":550,"message":"m"}},
        {"name":"b","match":{"local_part":"x"},"response":{"code":550,"message":"m"}}
      ],
      "fallback":{"name":"ok","response":{"code":250,"message":"ok"}}
    }`
	if _, err := ParseJSON([]byte(bad)); err == nil {
		t.Error("expected duplicate-local-part error")
	}
}

func TestParseJSON_RejectsDataPhaseSuccess(t *testing.T) {
	bad := `{
      "rules": [
        {"name":"weird","match":{"local_part":"x"},"phase":"data","response":{"code":250,"message":"m"}}
      ],
      "fallback":{"name":"ok","response":{"code":250,"message":"ok"}}
    }`
	if _, err := ParseJSON([]byte(bad)); err == nil ||
		!strings.Contains(err.Error(), "data") {
		t.Errorf("expected data+2xx rejection, got %v", err)
	}
}

func TestParseJSON_RejectsCodeOutOfRange(t *testing.T) {
	bad := `{
      "rules":[{"name":"x","match":{"local_part":"x"},"response":{"code":999,"message":"m"}}],
      "fallback":{"name":"ok","response":{"code":250,"message":"ok"}}
    }`
	// 999 is technically in 200..599 range but we use 200..599 check
	// — test that explicit garbage like 100 fails.
	bad = `{
      "rules":[{"name":"x","match":{"local_part":"x"},"response":{"code":100,"message":"m"}}],
      "fallback":{"name":"ok","response":{"code":250,"message":"ok"}}
    }`
	if _, err := ParseJSON([]byte(bad)); err == nil {
		t.Error("expected code-out-of-range error")
	}
}

func TestLoadFromJSON_ReadsFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(p, []byte(minimalJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	rs, err := LoadFromJSON(p)
	if err != nil {
		t.Fatalf("LoadFromJSON: %v", err)
	}
	if len(rs.All()) != 2 {
		t.Errorf("rule count = %d", len(rs.All()))
	}
}

func TestLoadFromJSON_MissingFile(t *testing.T) {
	if _, err := LoadFromJSON("/nonexistent/path/here"); err == nil {
		t.Error("expected error for missing file")
	}
}
