package tunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
)

func TestCombinedPaddingBoundary(t *testing.T) {
	var buf bytes.Buffer
	r, w := paddedStreams(t.Context(), combinedPaddingVersion, &buf, &buf, 0, false, false)
	payload := bytes.Repeat([]byte{25}, 9*maxPaddingPayload+5)
	if n, err := w.Write(payload); n != len(payload) || err != nil {
		t.Fatal(n, err)
	}
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(payload, got) {
		t.Fatal(len(got), err)
	}
	// Initial records may use 255 extra bytes even for a single byte. From
	// record nine onward the receiver must enforce the adaptive limit.
	for range 9 {
		buf.Write([]byte{0, 1, 255, 37})
		buf.Write(make([]byte, 255))
	}
	r, _ = paddedStreams(t.Context(), combinedPaddingVersion, &buf, io.Discard, 0, false, false)
	got, err = io.ReadAll(r)
	if err == nil || len(got) != 8 {
		t.Fatal(len(got), err)
	}
}

func TestCombinedPaddingSOCKSStrict(t *testing.T) {
	for _, both := range []bool{true, false} {
		target := testDestination(t, func(c net.Conn) { _, _ = io.Copy(c, c) })
		c, addr, start, _ := testClientWithDeferredStart(t, &Server{Username: "alice", Password: "secret", AllowPrivate: true, Padding: both, AdaptivePadding: true, RequireProtocolNegotiation: true})
		c.Padding, c.AdaptivePadding, c.RequireProtocolNegotiation = true, true, true
		start()
		conn, code := connectSOCKS(t, addr, target)
		defer conn.Close()
		if (code == 0) != both {
			t.Fatal(both, code)
		}
		if !both {
			continue
		}
		for i := range 15 {
			msg := bytes.Repeat([]byte{byte(i)}, i+1)
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, b); err != nil || !bytes.Equal(b, msg) {
				t.Fatal(i, err)
			}
		}
	}
}
