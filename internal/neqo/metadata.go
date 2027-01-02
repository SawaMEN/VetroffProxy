package neqo

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

const maxHeaders = 64 << 10

// encodePacketAddresses matches putFields(remote.String(), local.String())
// without allocating a pair of strings and a new field list per packet.
func encodePacketAddresses(dst []byte, remote, local netip.AddrPort) []byte {
	for _, addr := range [2]netip.AddrPort{remote, local} {
		start := len(dst)
		dst = binary.BigEndian.AppendUint32(dst, 0)
		dst = addr.AppendTo(dst)
		binary.BigEndian.PutUint32(dst[start:], uint32(len(dst)-start-4))
	}
	return dst
}

func putFields(fields ...string) []byte {
	var out []byte
	for _, v := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
		out = append(out, v...)
	}
	return out
}
func takeFields(p []byte) ([][]byte, error) {
	var fields [][]byte
	for len(p) > 0 {
		if len(p) < 4 {
			return nil, errProtocol
		}
		length := binary.BigEndian.Uint32(p)
		p = p[4:]
		if uint64(length) > uint64(len(p)) {
			return nil, errProtocol
		}
		n := int(length)
		fields = append(fields, p[:n])
		p = p[n:]
		if len(fields) > 256 {
			return nil, errProtocol
		}
	}
	return fields, nil
}
func requestMetadata(r *http.Request) ([]byte, error) {
	if r == nil || r.URL == nil || r.URL.Scheme != "https" || !httpguts.ValidHeaderFieldValue(r.Host) {
		return nil, errors.New("invalid Neqo request")
	}
	method := r.Method
	if method == "" {
		method = "GET"
	}
	if !httpguts.ValidHeaderFieldName(method) {
		return nil, errors.New("invalid method")
	}
	authority := r.Host
	if authority == "" {
		authority = r.URL.Host
	}
	path := r.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	fields := []string{method, "https", authority, path}
	if method == http.MethodConnect {
		if r.Host == "" {
			return nil, errors.New("CONNECT requires an explicit authority")
		}
		host, port, err := net.SplitHostPort(authority)
		n, parseErr := strconv.Atoi(port)
		if err != nil || parseErr != nil || host == "" || n < 1 || n > 65535 || strings.ContainsAny(host, " /\\@?#\t\r\n") {
			return nil, errors.New("invalid CONNECT authority")
		}
		// RFC 9114 classic CONNECT has authority only, no scheme or path.
		fields[1], fields[3] = "", ""
	}
	count := 0
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if lower == "content-length" {
			continue
		} // Request.ContentLength is authoritative.
		if !httpguts.ValidHeaderFieldName(lower) || lower == "connection" || lower == "upgrade" || lower == "transfer-encoding" || lower == "keep-alive" || lower == "proxy-connection" || lower == "host" {
			return nil, errors.New("unsupported Neqo header")
		}
		for _, v := range values {
			if !httpguts.ValidHeaderFieldValue(v) {
				return nil, errors.New("invalid Neqo header")
			}
			count++
			if count > 128 {
				return nil, errors.New("too many Neqo headers")
			}
			fields = append(fields, lower, v)
		}
	}
	if r.ContentLength > 0 {
		if count == 128 {
			return nil, errors.New("too many Neqo headers")
		}
		fields = append(fields, "content-length", strconv.FormatInt(r.ContentLength, 10))
	}
	metadata := putFields(fields...)
	if len(metadata) > maxHeaders {
		return nil, errors.New("Neqo request headers too large")
	}
	return metadata, nil
}

// serverAuthority accepts an HTTP origin authority, and requires a numeric
// explicit port for classic CONNECT. It is not a destination allowlist;
// authenticated target resolution and access checks belong to the handler.
func serverAuthority(authority string, connect bool) bool {
	if authority == "" || strings.ContainsAny(authority, " /\\@?#%\t\r\n") || !httpguts.ValidHeaderFieldValue(authority) {
		return false
	}
	if connect {
		host, port, err := net.SplitHostPort(authority)
		return err == nil && host != "" && serverPort(port)
	}
	u, err := url.Parse("https://" + authority)
	if err != nil || u.Host != authority || u.User != nil || u.Hostname() == "" || u.Path != "" {
		return false
	}
	if port := u.Port(); port != "" {
		return serverPort(port)
	}
	return !strings.HasSuffix(authority, ":")
}

func serverPort(port string) bool {
	if port == "" || strings.IndexFunc(port, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func serverHeaderAllowed(name string) bool {
	if !httpguts.ValidHeaderFieldName(name) {
		return false
	}
	switch name {
	case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "host", "te", "trailer":
		return false
	default:
		return true
	}
}

// serverRequest converts already-decoded HTTP/3 fields to a net/http request.
// RemoteAddr and state MUST come from the verified QUIC transport, never from
// HTTP headers. The actor is responsible for matching content length against
// received DATA/FIN, flow control, body ownership and request cancellation.
func serverRequest(metadata []byte, body io.ReadCloser, fin bool, remote netip.AddrPort, state tls.ConnectionState) (*http.Request, error) {
	if len(metadata) > maxHeaders || !remote.IsValid() || remote.Port() == 0 ||
		!state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h3" || state.CipherSuite == 0 {
		return nil, errProtocol
	}
	fields, err := takeFields(metadata)
	if err != nil || len(fields)%2 != 0 {
		return nil, errProtocol
	}
	pseudo := make(map[string]string, 4)
	headers := make(http.Header)
	regular := false
	length := int64(-1)
	for i := 0; i < len(fields); i += 2 {
		name, value := string(fields[i]), string(fields[i+1])
		if !httpguts.ValidHeaderFieldValue(value) || name != strings.ToLower(name) {
			return nil, errProtocol
		}
		if strings.HasPrefix(name, ":") {
			if regular {
				return nil, errProtocol
			}
			if _, ok := pseudo[name]; ok {
				return nil, errProtocol
			}
			switch name {
			case ":method", ":scheme", ":authority", ":path":
				pseudo[name] = value
			default:
				return nil, errProtocol
			}
			continue
		}
		regular = true
		if !serverHeaderAllowed(name) {
			return nil, errProtocol
		}
		if name == "content-length" {
			if length != -1 || value == "" || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return nil, errProtocol
			}
			length, err = strconv.ParseInt(value, 10, 64)
			if err != nil || length < 0 {
				return nil, errProtocol
			}
		}
		headers.Add(name, value)
	}
	method, authority := pseudo[":method"], pseudo[":authority"]
	connect := method == http.MethodConnect
	if !httpguts.ValidHeaderFieldName(method) || !serverAuthority(authority, connect) {
		return nil, errProtocol
	}
	var uri string
	var target *url.URL
	if connect {
		if len(pseudo) != 2 || length != -1 {
			return nil, errProtocol
		}
		uri = authority
		target = &url.URL{Host: authority}
	} else {
		uri = pseudo[":path"]
		if len(pseudo) != 4 || pseudo[":scheme"] != "https" || !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") || strings.Contains(uri, "#") {
			return nil, errProtocol
		}
		target, err = url.ParseRequestURI(uri)
		if err != nil || target.IsAbs() || target.Host != "" || target.Fragment != "" {
			return nil, errProtocol
		}
	}
	if fin {
		if length > 0 {
			return nil, errProtocol
		}
		body = http.NoBody
		length = 0
	} else if body == nil {
		return nil, errProtocol
	}
	return &http.Request{
		Method: method, URL: target, RequestURI: uri, Host: authority,
		Proto: "HTTP/3.0", ProtoMajor: 3, Header: headers, Body: body,
		ContentLength: length, RemoteAddr: remote.String(), TLS: &state,
	}, nil
}

// serverResponseMetadata converts validated application response headers to
// the bridge's status + name/value format. No connection-specific framing
// headers or unsupported response trailers are forwarded to HTTP/3.
func serverResponseMetadata(status int, headers http.Header) ([]byte, error) {
	if status < 200 || status > 599 {
		return nil, errProtocol
	}
	fields := []string{strconv.Itoa(status)}
	size := 7
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	seenLength := false
	for _, key := range keys {
		name := strings.ToLower(key)
		if !serverHeaderAllowed(name) {
			return nil, errProtocol
		}
		for _, value := range headers[key] {
			if !httpguts.ValidHeaderFieldValue(value) || len(fields) >= 255 || len(name) > maxHeaders-size-8 || len(value) > maxHeaders-size-8-len(name) {
				return nil, errProtocol
			}
			if name == "content-length" {
				if seenLength || value == "" || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
					return nil, errProtocol
				}
				if _, err := strconv.ParseInt(value, 10, 64); err != nil {
					return nil, errProtocol
				}
				seenLength = true
			}
			fields = append(fields, name, value)
			size += 8 + len(name) + len(value)
		}
	}
	return putFields(fields...), nil
}
