package neqo

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestClassicCONNECTMetadata(t *testing.T) {
	for _, authority := range []string{"example.org:443", "192.0.2.1:80", "[2001:db8::1]:8443"} {
		r, _ := http.NewRequest(http.MethodConnect, "https://proxy.example/", nil)
		r.Host = authority
		r.Header.Set("Proxy-Authorization", "Basic test-only")
		metadata, err := requestMetadata(r)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := takeFields(metadata)
		if err != nil || len(fields) != 6 || string(fields[0]) != "CONNECT" || len(fields[1]) != 0 || string(fields[2]) != authority || len(fields[3]) != 0 || string(fields[4]) != "proxy-authorization" {
			t.Fatalf("invalid classic CONNECT metadata: %v", err)
		}
	}
}

func TestCONNECTRejectsInvalidAuthority(t *testing.T) {
	for _, authority := range []string{"", "example.org", "example.org:0", "example.org:65536", ":443", "user@example.org:443", "example.org/path:443", "a b:443", "[::1]:-1"} {
		r, _ := http.NewRequest(http.MethodConnect, "https://proxy.example/", nil)
		r.Host = authority
		// An empty Host defaults to the origin for normal HTTP requests, but
		// CONNECT must carry an explicit destination authority.
		if _, err := requestMetadata(r); err == nil {
			t.Fatalf("accepted authority %q", authority)
		}
	}
}

func TestServerRequestMetadata(t *testing.T) {
	state := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, NegotiatedProtocol: "h3"}
	remote := netip.MustParseAddrPort("192.0.2.10:12345")
	body := io.NopCloser(strings.NewReader("echo"))
	fields := putFields(":method", "POST", ":scheme", "https", ":authority", "proxy.example:443", ":path", "/echo?x=1",
		"proxy-authorization", "Basic test-only", "content-length", "4")
	r, err := serverRequest(fields, body, false, remote, state)
	if err != nil {
		t.Fatal(err)
	}
	if r.Method != "POST" || r.Host != "proxy.example:443" || r.URL.Path != "/echo" || r.URL.RawQuery != "x=1" ||
		r.Header.Get("Proxy-Authorization") != "Basic test-only" || r.ContentLength != 4 || r.Body != body ||
		r.ProtoMajor != 3 || r.RemoteAddr != remote.String() || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.CipherSuite != state.CipherSuite {
		t.Fatal("request metadata was not preserved")
	}
	connect, err := serverRequest(putFields(":method", "CONNECT", ":authority", "[2001:db8::1]:443"), body, false, remote, state)
	if err != nil || connect.Method != "CONNECT" || connect.URL.Host != "[2001:db8::1]:443" || connect.ContentLength != -1 {
		t.Fatalf("classic CONNECT: %v", err)
	}
	get, err := serverRequest(putFields(":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/"), nil, true, remote, state)
	if err != nil || get.Body != http.NoBody || get.ContentLength != 0 {
		t.Fatalf("FIN with no body: %v", err)
	}
	state.HandshakeComplete = false
	if _, err := serverRequest(fields, body, false, remote, state); err == nil {
		t.Fatal("unverified transport created HTTP request")
	}
}

func TestServerRequestMetadataRejectsMalformed(t *testing.T) {
	state := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, NegotiatedProtocol: "h3"}
	remote := netip.MustParseAddrPort("192.0.2.10:12345")
	standard := []string{":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "/echo"}
	invalid := [][]string{
		{":method", "CONNECT", ":authority", "example.org"},
		{":method", "CONNECT", ":authority", "example.org:+443"},
		{":method", "CONNECT", ":authority", "user@example.org:443"},
		{":method", "CONNECT", ":authority", "example.org:443", ":path", "/"},
		{":method", "CONNECT", ":authority", "example.org:443", ":protocol", "connect-udp"},
		{":method", "POST", ":scheme", "http", ":authority", "proxy.example", ":path", "/"},
		{":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "https://evil.example/"},
		{":method", "POST", ":scheme", "https", ":authority", "proxy.example", ":path", "//evil.example/"},
		{"accept", "*/*", ":method", "GET", ":scheme", "https", ":authority", "proxy.example", ":path", "/"},
	}
	for _, suffix := range [][]string{
		{":authority", "other.example"}, {"Host", "other.example"}, {"host", "other.example"},
		{"connection", "close"}, {"transfer-encoding", "chunked"}, {"te", "trailers"},
		{"content-length", "1", "content-length", "1"}, {"content-length", "-1"},
		{"content-length", "+1"}, {"content-length", "99999999999999999999999"},
		{"proxy-authorization", "bad\r\nheader"}, {"content-length"},
	} {
		invalid = append(invalid, append(append([]string(nil), standard...), suffix...))
	}
	for i, fields := range invalid {
		if _, err := serverRequest(putFields(fields...), http.NoBody, false, remote, state); err == nil {
			t.Fatalf("accepted malformed request %d", i)
		}
	}
	if _, err := serverRequest(putFields(append(standard, "content-length", "5")...), nil, true, remote, state); err == nil {
		t.Fatal("accepted FIN before declared content length")
	}
	if _, err := serverRequest(putFields(standard...), nil, false, remote, state); err == nil {
		t.Fatal("accepted missing streaming body")
	}
}

func TestServerResponseMetadata(t *testing.T) {
	metadata, err := serverResponseMetadata(200, http.Header{
		"Content-Type": {"application/octet-stream"},
		"X-Test":       {"one", "two"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fields, err := takeFields(metadata)
	if err != nil || len(fields) != 7 || string(fields[0]) != "200" || string(fields[1]) != "content-type" {
		t.Fatalf("response fields: %v", err)
	}
	for _, headers := range []http.Header{
		{"Connection": {"close"}},
		{"X-Test": {"bad\r\nvalue"}},
		{"Content-Length": {"1", "2"}},
		{"Content-Length": {"-1"}},
		{"X-Test": {strings.Repeat("x", maxHeaders)}},
	} {
		if _, err := serverResponseMetadata(200, headers); err == nil {
			t.Fatal("accepted invalid response headers")
		}
	}
	if _, err := serverResponseMetadata(101, nil); err == nil {
		t.Fatal("accepted HTTP/1 upgrade in H3")
	}
}
