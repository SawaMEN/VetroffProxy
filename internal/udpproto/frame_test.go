package udpproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestStreamFramesRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	for _, input := range []Packet{
		{Host: "127.0.0.1", Port: 53, Data: []byte("first")},
		{Host: "::1", Port: 5544, Data: bytes.Repeat([]byte{0x7f}, 800)},
		{Host: "dns.example", Port: 53, Data: []byte("third")},
	} {
		raw, err := Encode(input)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteFrame(&buf, raw); err != nil {
			t.Fatal(err)
		}
	}
	for _, host := range []string{"127.0.0.1", "::1", "dns.example"} {
		raw, err := ReadFrame(&buf)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Parse(raw)
		if err != nil || got.Host != host {
			t.Fatalf("got %+v, %v", got, err)
		}
	}
	if _, err := ReadFrame(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestStreamFrameRejectsInvalidAndTruncated(t *testing.T) {
	p, _ := Encode(Packet{Host: "127.0.0.1", Port: 53, Data: []byte{1}})
	var valid bytes.Buffer
	if err := WriteFrame(&valid, p); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		{0, 0},
		{0xff, 0xff},
		{0, byte(len(p)), 1, 2},
		append([]byte{0, byte(len(p))}, bytes.Repeat([]byte{0}, len(p))...),
	} {
		if _, err := ReadFrame(bytes.NewReader(raw)); err == nil {
			t.Fatalf("accepted %v", raw[:2])
		}
	}
	for i := 1; i < valid.Len(); i++ {
		if _, err := ReadFrame(bytes.NewReader(valid.Bytes()[:i])); err == nil {
			t.Fatalf("accepted truncated frame at %d", i)
		}
	}
	if err := WriteFrame(io.Discard, []byte{0}); !errors.Is(err, ErrFrame) {
		t.Fatalf("accepted malformed frame: %v", err)
	}
	var oversized [2]byte
	binary.BigEndian.PutUint16(oversized[:], MaxDatagram+1)
	if _, err := ReadFrame(bytes.NewReader(oversized[:])); !errors.Is(err, ErrFrame) {
		t.Fatalf("accepted oversized header: %v", err)
	}
}

func TestReadFrameIntoOwnershipAndBounds(t *testing.T) {
	raw, err := Encode(Packet{Host: "127.0.0.1", Port: 53, Data: []byte("payload")})
	if err != nil {
		t.Fatal(err)
	}
	var stream bytes.Buffer
	if err := WriteFrame(&stream, raw); err != nil {
		t.Fatal(err)
	}
	scratch := make([]byte, MaxDatagram)
	got, err := ReadFrameInto(&stream, scratch[:0])
	if err != nil || !bytes.Equal(raw, got) || &got[0] != &scratch[0] {
		t.Fatalf("scratch not reused: %v", err)
	}
	var short bytes.Buffer
	if err := WriteFrame(&short, raw); err != nil {
		t.Fatal(err)
	}
	got, err = ReadFrameInto(&short, scratch[:1:1])
	if err != nil || !bytes.Equal(raw, got) || &got[0] == &scratch[0] {
		t.Fatalf("short scratch fallback failed: %v", err)
	}
}

func BenchmarkReadFrameOwnership(b *testing.B) {
	raw, _ := Encode(Packet{Host: "127.0.0.1", Port: 53, Data: make([]byte, 1024)})
	var stream bytes.Buffer
	if err := WriteFrame(&stream, raw); err != nil {
		b.Fatal(err)
	}
	for _, reuse := range []bool{false, true} {
		name := "owned"
		if reuse {
			name = "scratch"
		}
		b.Run(name, func(b *testing.B) {
			var reader bytes.Reader
			var scratch []byte
			if reuse {
				scratch = make([]byte, MaxDatagram)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				reader.Reset(stream.Bytes())
				if _, err := ReadFrameInto(&reader, scratch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestFrameValidationRejectsInvalidAddressesAndPorts(t *testing.T) {
	for _, raw := range [][]byte{
		{0, 0, 0, 1, 192, 0, 2, 1, 0, 0},
		{0, 0, 0, 4, 1, 2, 3, 4},
		{0, 0, 0, 3, 1, '/', 0, 53},
		{0, 0, 0, 3, 9, 'a', 0, 53},
	} {
		if err := WriteFrame(io.Discard, raw); !errors.Is(err, ErrFrame) {
			t.Fatalf("write accepted invalid packet: %v", raw)
		}
		framed := append([]byte{0, byte(len(raw))}, raw...)
		if _, err := ReadFrame(bytes.NewReader(framed)); !errors.Is(err, ErrFrame) {
			t.Fatalf("read accepted invalid packet: %v", raw)
		}
	}
}

func BenchmarkFrameValidation(b *testing.B) {
	for _, host := range []string{"192.0.2.1", "2001:db8::1", "dns.example"} {
		b.Run(host, func(b *testing.B) {
			wire, err := Encode(Packet{Host: host, Port: 53, Data: make([]byte, 1024)})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(wire)))
			for i := 0; i < b.N; i++ {
				if err := WriteFrame(io.Discard, wire); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

type frameSink struct {
	bytes.Buffer
	calls int
	limit int
}

func (s *frameSink) Write(data []byte) (int, error) {
	s.calls++
	if s.limit > 0 && len(data) > s.limit {
		data = data[:s.limit]
	}
	return s.Buffer.Write(data)
}

func TestFrameBufferMatchesWireAndOwnsPacket(t *testing.T) {
	for _, host := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1", "dns.example"} {
		header, err := Encode(Packet{Host: host, Port: 53})
		if err != nil {
			t.Fatal(err)
		}
		for _, size := range []int{0, 1, MaxDatagram - len(header)} {
			packet := Packet{Host: host, Port: 53, Data: bytes.Repeat([]byte{0xa5}, size)}
			wire, err := Encode(packet)
			if err != nil {
				t.Fatal(err)
			}
			frame, err := EncodeFrameBuffer(packet)
			if err != nil {
				t.Fatal(err)
			}
			clear(packet.Data)
			var want bytes.Buffer
			if err := WriteFrame(&want, wire); err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int{0, 3} {
				got := &frameSink{limit: limit}
				if err := WriteFrameBuffer(got, frame); err != nil || !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Fatalf("%s / %d / %d: changed frame %v", host, size, limit, err)
				}
				if limit == 0 && got.calls != 1 {
					t.Fatalf("expected one write, got %d", got.calls)
				}
			}
		}
		if _, err := EncodeFrameBuffer(Packet{Host: host, Port: 53, Data: make([]byte, MaxDatagram-len(header)+1)}); !errors.Is(err, ErrPacket) {
			t.Fatal("oversized packet accepted")
		}
	}
}

func TestFrameBufferRejectsInvalidBeforeWrite(t *testing.T) {
	for _, b := range [][]byte{nil, {0}, {0, 0}, make([]byte, 12), make([]byte, MaxDatagram+3)} {
		var sink frameSink
		if err := WriteFrameBuffer(&sink, b); !errors.Is(err, ErrFrame) || sink.calls != 0 {
			t.Fatalf("malformed frame of length %d was submitted", len(b))
		}
	}
}

func BenchmarkStreamFrameWrite(b *testing.B) {
	packet := Packet{Host: "192.0.2.1", Port: 443, Data: make([]byte, 1024)}
	wire, _ := Encode(packet)
	frame, _ := EncodeFrameBuffer(packet)
	b.Run("split", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := WriteFrame(io.Discard, wire); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("combined", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := WriteFrameBuffer(io.Discard, frame); err != nil {
				b.Fatal(err)
			}
		}
	})
}
