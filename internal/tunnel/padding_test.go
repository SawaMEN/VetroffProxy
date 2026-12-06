package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

// Convenience constructors for test fixtures use the production implementation.
func newAdaptivePaddingWriter(w io.Writer) *paddingWriter {
	return newShapedAdaptivePaddingWriter(w, context.Background(), 0, false, false)
}

func newTimedAdaptivePaddingWriter(w io.Writer, ctx context.Context, maxDelay time.Duration) *paddingWriter {
	return newShapedAdaptivePaddingWriter(w, ctx, maxDelay, false, false)
}

func TestPaddingRoundTripAndBoundedOverhead(t *testing.T) {
	for _, size := range []int{0, 1, 64, 16384, 16385, 131072, 300000} {
		source := bytes.Repeat([]byte{0x61}, size)
		var wire bytes.Buffer
		writer := newPaddingWriter(&wire)
		if n, err := writer.Write(source); err != nil || n != size {
			t.Fatalf("size %d write %d %v", size, n, err)
		}
		encoded := bytes.Clone(wire.Bytes())
		got, err := io.ReadAll(newPaddingReader(bytes.NewReader(encoded)))
		if err != nil || !bytes.Equal(got, source) {
			t.Fatalf("size %d decode: %v", size, err)
		}
		if len(encoded) > size+initialPaddingRecords*(3+maxPaddingBytes) {
			t.Fatal("padding budget exceeded")
		}
		offset, consumed := 0, 0
		for i := 0; i < initialPaddingRecords && consumed < size; i++ {
			n := int(binary.BigEndian.Uint16(encoded[offset : offset+2]))
			pad := int(encoded[offset+2])
			offset += 3
			if n < 1 || n > maxPaddingPayload {
				t.Fatal("invalid encoder record")
			}
			if !bytes.Equal(encoded[offset+n:offset+n+pad], make([]byte, pad)) {
				t.Fatal("padding leaked pooled plaintext")
			}
			offset += n + pad
			consumed += n
		}
		if !bytes.Equal(encoded[offset:], source[consumed:]) {
			t.Fatal("raw tail differs")
		}
	}
}
func TestPaddingSmallWritesAndReads(t *testing.T) {
	var wire, source bytes.Buffer
	writer := newPaddingWriter(&wire)
	if n, err := writer.Write(nil); n != 0 || err != nil || writer.records != initialPaddingRecords {
		t.Fatal("empty write emitted record")
	}
	for i := 0; i < 12; i++ {
		p := bytes.Repeat([]byte{byte(i)}, i+1)
		source.Write(p)
		if _, err := writer.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	reader := newPaddingReader(&wire)
	if n, err := reader.Read(nil); n != 0 || err != nil || reader.records != initialPaddingRecords {
		t.Fatal("empty read consumed record")
	}
	var got bytes.Buffer
	var one [1]byte
	for {
		n, err := reader.Read(one[:])
		got.Write(one[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got.Bytes(), source.Bytes()) {
		t.Fatal("small operations changed bytes")
	}
}
func TestPaddingRejectsTruncation(t *testing.T) {
	var wire bytes.Buffer
	if _, err := newPaddingWriter(&wire).Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	encoded := bytes.Clone(wire.Bytes())
	for cut := 1; cut < len(encoded); cut++ {
		r := newPaddingReader(bytes.NewReader(encoded[:cut]))
		got, err := io.ReadAll(r)
		if !errors.Is(err, io.ErrUnexpectedEOF) || len(got) != 0 {
			t.Fatalf("cut %d: %q %v", cut, got, err)
		}
		var b [1]byte
		if _, again := r.Read(b[:]); !errors.Is(again, io.ErrUnexpectedEOF) {
			t.Fatal("decoder recovered after damaged record")
		}
	}
	for _, length := range []uint16{0, maxPaddingPayload + 1, 65535} {
		encoded := binary.BigEndian.AppendUint16(nil, length)
		encoded = append(encoded, 0)
		if _, err := io.ReadAll(newPaddingReader(bytes.NewReader(encoded))); err == nil {
			t.Fatalf("accepted length %d", length)
		}
	}
}

type limitedWriter struct {
	target io.Writer
	limit  int
}

func (w limitedWriter) Write(p []byte) (int, error) { return w.target.Write(p[:min(len(p), w.limit)]) }

type failedWriter struct{ calls int }

func (w *failedWriter) Write([]byte) (int, error) { w.calls++; return 0, io.ErrClosedPipe }
func TestPaddingShortAndFailedWrites(t *testing.T) {
	var wire bytes.Buffer
	w := newPaddingWriter(limitedWriter{&wire, 1})
	if _, err := w.Write([]byte("short writer")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(newPaddingReader(&wire))
	if err != nil || string(got) != "short writer" {
		t.Fatalf("short writes: %q %v", got, err)
	}
	failed := &failedWriter{}
	w = newPaddingWriter(failed)
	for i := 0; i < 2; i++ {
		if n, err := w.Write([]byte("secret")); n != 0 || !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("failed write %d %v", n, err)
		}
	}
	if failed.calls != 1 {
		t.Fatal("retried partially emitted stream")
	}
	w = newPaddingWriter(limitedWriter{io.Discard, 0})
	if _, err := w.Write([]byte("no progress")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}
func TestPaddingNegotiationValues(t *testing.T) {
	for _, values := range [][]string{{paddingVersion, paddingVersion}, {"unknown"}, {""}, {paddingVersion + ", " + paddingVersion}} {
		header := http.Header{}
		for _, v := range values {
			header.Add(paddingHeader, v)
		}
		if _, err := paddingModeRequested(header); err == nil {
			t.Errorf("accepted ambiguous mode %q", values)
		}
	}
}
func TestPaddingNegotiationAcceptedModes(t *testing.T) {
	for _, want := range []string{"", paddingVersion, adaptivePaddingVersion} {
		header := http.Header{}
		if want != "" {
			header.Set(paddingHeader, want)
		}
		if got, err := paddingModeRequested(header); err != nil || got != want {
			t.Fatalf("mode %q: got %q, err=%v", want, got, err)
		}
	}
	header := http.Header{}
	header.Set(paddingHeader, paddingVersion)
	header["x-vetroff-padding"] = []string{adaptivePaddingVersion}
	if _, err := paddingModeRequested(header); err == nil {
		t.Fatal("duplicate case aliases accepted")
	}
}

func FuzzPaddingDecoder(f *testing.F) {
	f.Add([]byte{0, 1, 0, 'a'})
	f.Add([]byte{0, 0, 0})
	f.Add([]byte{255, 255, 255})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 1<<16 {
			t.Skip()
		}
		payload, _ := io.ReadAll(newPaddingReader(bytes.NewReader(wire)))
		if len(payload) > len(wire) {
			t.Fatal("decoder expanded wire payload")
		}
	})
}

func TestPaddingReleasesBufferAfterInitialRecords(t *testing.T) {
	var wire bytes.Buffer
	w := newPaddingWriter(&wire)
	for i := 0; i < initialPaddingRecords; i++ {
		if _, err := w.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	r := newPaddingReader(&wire)
	got, err := io.ReadAll(r)
	if err != nil || len(got) != initialPaddingRecords {
		t.Fatal(err)
	}
	if r.buffer != nil || r.pending != nil {
		t.Fatal("initial buffer retained in raw phase")
	}
}

type byteCounter struct{ n int }

func (c *byteCounter) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

// Measures the cold framing prefix, rather than hiding it in a long raw stream.
// Discards the wire output; it is an encoder CPU/overhead microbenchmark only.
func BenchmarkInitialPaddingEncoder(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{{"64B", 64}, {"16KiB", 16 << 10}, {"128KiB", 128 << 10}} {
		b.Run(tc.name, func(b *testing.B) {
			payload := bytes.Repeat([]byte{0x42}, tc.size)
			counter := new(byteCounter)
			wireBytes := 0
			b.SetBytes(int64(tc.size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				counter.n = 0
				w := newPaddingWriter(counter)
				if _, err := w.Write(payload); err != nil {
					b.Fatal(err)
				}
				wireBytes += counter.n
			}
			b.StopTimer()
			b.ReportMetric(float64(wireBytes)/float64(b.N)-float64(tc.size), "extra-B/op")
		})
	}
}

func TestPaddingReaderBufferGrowthAndRelease(t *testing.T) {
	var wire bytes.Buffer
	sizes := []int{32, 64, 900, 2048, maxPaddingPayload, 64, 32, 1}
	for i, size := range sizes {
		var header [3]byte
		binary.BigEndian.PutUint16(header[:2], uint16(size))
		header[2] = 24
		wire.Write(header[:])
		wire.Write(bytes.Repeat([]byte{byte(i + 1)}, size))
		wire.Write(make([]byte, 24))
	}
	wire.WriteString("raw tail")
	r := newPaddingReader(&wire)
	previous := 0
	for i, size := range sizes {
		got := make([]byte, size)
		// Read in two pieces to exercise pending bytes across Read calls.
		n, err := r.Read(got[:1])
		if n != 1 || err != nil {
			t.Fatalf("record %d: first read %d %v", i, n, err)
		}
		if _, err := io.ReadFull(r, got[1:]); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, bytes.Repeat([]byte{byte(i + 1)}, size)) {
			t.Fatal("payload changed during buffer growth")
		}
		capacity := cap(r.buffer)
		if i == 0 && capacity != 512 {
			t.Fatalf("small record retained %d bytes", capacity)
		}
		if i == 1 && capacity != previous {
			t.Fatal("small record caused unnecessary growth")
		}
		if i == len(sizes)-1 {
			if r.buffer != nil || r.pending != nil {
				t.Fatal("initial framing buffer not released")
			}
		} else if capacity < size+24 || capacity < previous || capacity > maxPaddingPayload+maxPaddingBytes {
			t.Fatalf("record %d: invalid capacity %d", i, capacity)
		}
		previous = capacity
	}
	tail, err := io.ReadAll(r)
	if err != nil || string(tail) != "raw tail" {
		t.Fatalf("raw phase: %q %v", tail, err)
	}
}

func TestAdaptivePaddingReaderSmallBufferAndTruncation(t *testing.T) {
	wire := append([]byte{0, 3, 1}, []byte("abc")...)
	wire = append(wire, 0)
	// The second record is missing its padding. Do not return its payload.
	wire = append(wire, 0, 3, 1, 'd', 'e', 'f')
	r := newAdaptivePaddingReader(bytes.NewReader(wire))
	var got [3]byte
	if n, err := r.Read(got[:]); n != 3 || err != nil || string(got[:]) != "abc" || cap(r.buffer) != 512 {
		t.Fatalf("small adaptive record: %d %q %v", n, got, err)
	}
	if n, err := r.Read(got[:]); n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) || r.buffer != nil {
		t.Fatalf("truncated record: %d %v", n, err)
	}
}

func BenchmarkPaddingReaderSmallRecords(b *testing.B) {
	var encoded bytes.Buffer
	for i := 0; i < initialPaddingRecords; i++ {
		encoded.Write([]byte{0, 32, 24})
		encoded.Write(make([]byte, 32+24))
	}
	wire := encoded.Bytes()
	var scratch [32]byte
	b.SetBytes(32 * initialPaddingRecords)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := newPaddingReader(bytes.NewReader(wire))
		for j := 0; j < initialPaddingRecords; j++ {
			if _, err := io.ReadFull(r, scratch[:]); err != nil {
				b.Fatal(err)
			}
		}
	}
}
