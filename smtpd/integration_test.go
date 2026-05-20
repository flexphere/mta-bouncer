package smtpd_test

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/flexphere/mta-bouncer/rules"
	"github.com/flexphere/mta-bouncer/smtpd"
)

const testRulesJSON = `{
  "rules": [
    {
      "name": "rejectrcpt",
      "match": { "local_part": "reject" },
      "phase": "rcpt",
      "response": { "code": 550, "enhanced_code": "5.1.1", "message": "{addr}: User unknown" }
    },
    {
      "name": "tempfail",
      "match": { "local_part": "tempfail" },
      "phase": "rcpt",
      "response": { "code": 421, "enhanced_code": "4.7.0", "message": "Temporarily deferred" }
    },
    {
      "name": "toobig",
      "match": { "local_part": "toobig" },
      "phase": "data",
      "response": { "code": 552, "enhanced_code": "5.3.4", "message": "Message too big" }
    }
  ],
  "fallback": {
    "name": "success",
    "phase": "rcpt",
    "response": { "code": 250, "enhanced_code": "2.0.0", "message": "Ok" }
  }
}`

// testServer starts a plaintext SMTP server on an ephemeral loopback
// port using the in-line rules above.
func testServer(t *testing.T) (addr string, shutdown func()) {
	t.Helper()

	rs, err := rules.ParseJSON([]byte(testRulesJSON))
	if err != nil {
		t.Fatalf("parse rules: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	be := smtpd.New(rs, slog.New(slog.NewTextHandler(io.Discard, nil)))

	srv := smtp.NewServer(be)
	srv.Domain = "mta-bouncer.test"
	srv.AllowInsecureAuth = true
	srv.MaxMessageBytes = 10 * 1024 * 1024
	srv.ReadTimeout = 5 * time.Second
	srv.WriteTimeout = 5 * time.Second

	go func() {
		_ = srv.Serve(ln)
	}()

	return ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

type smtpResp struct {
	rcptCode int
	rcptMsg  string
	dataCode int
	dataMsg  string
}

// driveSMTP runs MAIL FROM → RCPT TO (and optionally DATA + body),
// returning the response codes for each phase.
func driveSMTP(t *testing.T, addr, mailFrom, rcptTo string, sendData bool) smtpResp {
	t.Helper()

	conn, err := textproto.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()

	if _, _, err := conn.ReadCodeLine(220); err != nil {
		t.Fatalf("greeting: %v", err)
	}
	if err := conn.PrintfLine("EHLO test"); err != nil {
		t.Fatalf("EHLO write: %v", err)
	}
	for {
		line, err := conn.ReadLine()
		if err != nil {
			t.Fatalf("EHLO read: %v", err)
		}
		if len(line) < 4 {
			t.Fatalf("EHLO short line: %q", line)
		}
		if line[3] == ' ' {
			break
		}
	}

	if err := conn.PrintfLine("MAIL FROM:<%s>", mailFrom); err != nil {
		t.Fatalf("MAIL write: %v", err)
	}
	if _, _, err := conn.ReadCodeLine(250); err != nil {
		t.Fatalf("MAIL response: %v", err)
	}

	if err := conn.PrintfLine("RCPT TO:<%s>", rcptTo); err != nil {
		t.Fatalf("RCPT write: %v", err)
	}
	rcptCode, rcptMsg, err := readPossiblyMultilineResponse(conn)
	if err != nil {
		t.Fatalf("RCPT read: %v", err)
	}

	resp := smtpResp{rcptCode: rcptCode, rcptMsg: rcptMsg}

	if !sendData || rcptCode/100 != 2 {
		_ = conn.PrintfLine("QUIT")
		return resp
	}

	if err := conn.PrintfLine("DATA"); err != nil {
		t.Fatalf("DATA write: %v", err)
	}
	if _, _, err := conn.ReadCodeLine(354); err != nil {
		t.Fatalf("DATA 354: %v", err)
	}
	body := "From: test\r\nTo: test\r\nSubject: x\r\n\r\nhello\r\n.\r\n"
	if _, err := conn.W.WriteString(body); err != nil {
		t.Fatalf("body write: %v", err)
	}
	if err := conn.W.Flush(); err != nil {
		t.Fatalf("body flush: %v", err)
	}
	dataCode, dataMsg, err := readPossiblyMultilineResponse(conn)
	if err != nil {
		t.Fatalf("DATA final read: %v", err)
	}
	resp.dataCode = dataCode
	resp.dataMsg = dataMsg

	_ = conn.PrintfLine("QUIT")
	return resp
}

func readPossiblyMultilineResponse(conn *textproto.Conn) (int, string, error) {
	var (
		code int
		msgs []string
	)
	for {
		line, err := conn.ReadLine()
		if err != nil {
			return 0, "", err
		}
		if len(line) < 4 {
			return 0, "", fmt.Errorf("short line %q", line)
		}
		c := 0
		for _, ch := range line[:3] {
			if ch < '0' || ch > '9' {
				return 0, "", fmt.Errorf("non-digit code %q", line)
			}
			c = c*10 + int(ch-'0')
		}
		if code == 0 {
			code = c
		}
		msgs = append(msgs, line[4:])
		if line[3] == ' ' {
			break
		}
	}
	return code, strings.Join(msgs, "\n"), nil
}

func TestSMTP_RCPTPhaseRulesProduceExpectedCodes(t *testing.T) {
	addr, shutdown := testServer(t)
	defer shutdown()

	cases := []struct {
		name        string
		rcpt        string
		wantCode    int
		wantContain string
	}{
		{"reject", "reject@x.test", 550, "User unknown"},
		{"tempfail", "tempfail@x.test", 421, "Temporarily deferred"},
		{"success", "anyone@x.test", 250, "I'll make sure"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			resp := driveSMTP(t, addr, "sender@x.test", tc.rcpt, false)
			if resp.rcptCode != tc.wantCode {
				t.Errorf("RCPT code = %d, want %d; msg=%q", resp.rcptCode, tc.wantCode, resp.rcptMsg)
			}
			if !strings.Contains(resp.rcptMsg, tc.wantContain) {
				t.Errorf("RCPT msg %q does not contain %q", resp.rcptMsg, tc.wantContain)
			}
		})
	}
}

func TestSMTP_DATAPhaseRuleRejectsAfterBody(t *testing.T) {
	addr, shutdown := testServer(t)
	defer shutdown()

	resp := driveSMTP(t, addr, "s@x.test", "toobig@x.test", true)
	if resp.rcptCode != 250 {
		t.Fatalf("RCPT should accept (250), got %d %q", resp.rcptCode, resp.rcptMsg)
	}
	if resp.dataCode != 552 {
		t.Errorf("DATA code = %d, want 552; msg=%q", resp.dataCode, resp.dataMsg)
	}
	if !strings.Contains(resp.dataMsg, "Message too big") {
		t.Errorf("DATA msg %q missing trigger", resp.dataMsg)
	}
}

func TestSMTP_SuccessPathReturnsQueuedID(t *testing.T) {
	addr, shutdown := testServer(t)
	defer shutdown()

	resp := driveSMTP(t, addr, "s@x.test", "ok@x.test", true)
	if resp.rcptCode != 250 {
		t.Fatalf("RCPT not accepted: %d %q", resp.rcptCode, resp.rcptMsg)
	}
	if resp.dataCode != 250 {
		t.Fatalf("DATA not accepted: %d %q", resp.dataCode, resp.dataMsg)
	}
	if !strings.Contains(resp.dataMsg, "queued as") {
		t.Errorf("DATA msg %q missing 'queued as'", resp.dataMsg)
	}
}
