package proxyproto

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// sendThenRead writes data and reads any echo. The harness only needs
// the server side of the wrapped listener to Accept and we read whatever
// RemoteAddr it sees, so the test focuses on the address-translation
// behavior.

func TestWrap_NoTrustedCIDRs_ModeUseReturnsListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	got, err := Wrap(ln, ModeUse, nil)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if got != ln {
		t.Errorf("expected original listener back when no CIDRs in ModeUse, got %T", got)
	}
}

func TestWrap_PROXYv1HeaderRewritesRemoteAddr(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	wrapped, err := Wrap(ln, ModeUse, []string{"127.0.0.0/8"})
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	accepted := make(chan struct {
		remote net.Addr
		err    error
	}, 1)
	go func() {
		c, err := wrapped.Accept()
		if err != nil {
			accepted <- struct {
				remote net.Addr
				err    error
			}{nil, err}
			return
		}
		defer c.Close()
		// Force the PROXY parser to consume the header.
		br := bufio.NewReader(c)
		_, _ = br.Peek(1)
		accepted <- struct {
			remote net.Addr
			err    error
		}{c.RemoteAddr(), nil}
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	header := "PROXY TCP4 192.0.2.10 198.51.100.1 56324 25\r\n"
	if _, err := conn.Write([]byte(header)); err != nil {
		t.Fatal(err)
	}
	// Send a single byte so the parser commits, then close.
	if _, err := conn.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}

	select {
	case res := <-accepted:
		if res.err != nil && res.err != io.EOF {
			t.Fatalf("accept err: %v", res.err)
		}
		host, _, err := net.SplitHostPort(res.remote.String())
		if err != nil {
			t.Fatalf("split: %v", err)
		}
		if host != "192.0.2.10" {
			t.Errorf("remote IP = %q, want 192.0.2.10 (proxy v1 source)", host)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for accept")
	}
}

func TestWrap_ModeRequireRejectsUntrustedPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	wrapped, err := Wrap(ln, ModeRequire, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		c, err := wrapped.Accept()
		if err != nil {
			done <- err
			return
		}
		// Force header parse to fail by reading.
		br := bufio.NewReader(c)
		_, perr := br.Peek(1)
		c.Close()
		done <- perr
	}()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Untrusted peer (127.0.0.1) sends no PROXY header.
	_, _ = conn.Write([]byte("EHLO\r\n"))

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected accept/read error for untrusted peer")
		}
		// The reject error message contains "policy".
		if !strings.Contains(strings.ToLower(err.Error()), "proxy") &&
			!strings.Contains(strings.ToLower(err.Error()), "policy") &&
			err != io.EOF {
			t.Logf("got error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for reject")
	}
}

func TestParseCIDRs_AllowsBareIP(t *testing.T) {
	n, err := parseCIDRs([]string{"10.0.0.5", "2001:db8::1"})
	if err != nil {
		t.Fatalf("parseCIDRs: %v", err)
	}
	if len(n) != 2 {
		t.Fatalf("len = %d", len(n))
	}
	if ones, bits := n[0].Mask.Size(); ones != 32 || bits != 32 {
		t.Errorf("IPv4 bare became /%d-%d", ones, bits)
	}
}
