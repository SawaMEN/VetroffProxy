package udpproto

import (
	"bytes"
	"testing"
)

func FuzzUDPFrameRoundTrip(f *testing.F) {
	for _, host := range []string{"127.0.0.1", "::1", "node.example"} {
		p, err := Encode(Packet{Host: host, Port: 53, Data: []byte("test")})
		if err != nil {
			f.Fatal(err)
		}
		var buf bytes.Buffer
		if err := WriteFrame(&buf, p); err != nil {
			f.Fatal(err)
		}
		f.Add(buf.Bytes())
	}
	f.Add([]byte{0, 8})
	f.Add([]byte{0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxDatagram+FramePrefixSize+1 {
			return
		}
		reader := bytes.NewReader(data)
		var storage [MaxDatagram]byte
		packet, err := ReadFrameInto(reader, storage[:])
		if err != nil {
			return
		}
		if len(packet) > MaxDatagram {
			t.Fatal("unbounded frame")
		}
		if _, err := Parse(packet); err != nil {
			t.Fatal("frame and packet disagree")
		}
		var out bytes.Buffer
		if err := WriteFrame(&out, packet); err != nil || !bytes.Equal(out.Bytes(), data[:len(data)-reader.Len()]) {
			t.Fatal("round-trip changed bytes")
		}
	})
}
