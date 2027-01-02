package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/access"
	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

// One sentinel byte detects truncation, including on connected UDP sockets.
const udpFramePoolSize = udpproto.FramePrefixSize + udpproto.MaxDatagram + 1

var udpFramePool = sync.Pool{New: func() any { return new([udpFramePoolSize]byte) }}

type pooledUDPFrame struct {
	buf *[udpFramePoolSize]byte
	n   int
}

func (p pooledUDPFrame) release() {
	if p.buf != nil {
		clear(p.buf[:p.n])
		udpFramePool.Put(p.buf)
	}
}

// UDP stream v2 is intentionally separate from the one-datagram POST v1.
// An association multiplexes destinations over one authenticated request;
// each destination has one connected UDP socket until idle, evicted or closed.
const (
	udpStreamPath     = "/.well-known/vetroff-udp-stream-v2"
	udpStreamLifetime = 10 * time.Minute
	udpFlowIdle       = 30 * time.Second
	udpStreamFlows    = 16
	udpStreamQueued   = 32
)

// Use a comparable host/port tuple rather than allocating a formatted
// address on every datagram. Host spelling remains significant as before.
type udpStreamKey struct {
	host string
	port uint16
}

type udpStreamFlow struct {
	conn   net.Conn
	header []byte
	mu     sync.Mutex
	last   time.Time
	dead   atomic.Bool
}

// The reader and sender both refresh the same deadline and LRU timestamp.
func (f *udpStreamFlow) touch() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = time.Now()
	_ = f.conn.SetReadDeadline(f.last.Add(udpFlowIdle))
	return f.last
}

func (f *udpStreamFlow) activity() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last
}

// Read straight into the eventual queued frame. Only the fixed address
// header needs copying, and oversize datagrams never enter the queue.
func (f *udpStreamFlow) readReply() (pooledUDPFrame, error) {
	buf := udpFramePool.Get().(*[udpFramePoolSize]byte)
	n, err := f.conn.Read(buf[len(f.header):])
	pkt := pooledUDPFrame{buf: buf, n: len(f.header) + n}
	if err != nil || pkt.n >= udpFramePoolSize {
		pkt.release()
		return pooledUDPFrame{}, err
	}
	copy(buf[:], f.header)
	return pkt, nil
}

// Drain only frames already queued, without a coalescing timer. The caller
// is the sole consumer, so the snapshot never waits for a new packet.
func writeUDPBatch(w io.Writer, first pooledUDPFrame, out <-chan pooledUDPFrame, flush func() error) error {
	pkt := first
	for extra := min(len(out), 7); ; extra-- {
		err := udpproto.WriteFrameBuffer(w, pkt.buf[:pkt.n])
		pkt.release()
		if err != nil {
			return err
		}
		if extra == 0 {
			return flush()
		}
		pkt = <-out
	}
}

func (s *Server) serveUDPStream(w http.ResponseWriter, r *http.Request) {
	if !s.acquireTunnel() {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	defer s.activeTunnels.Add(-1)
	_, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unavailable", http.StatusInternalServerError)
		return
	}
	controller := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	// Flush headers inside the bounded association lifetime.
	w.WriteHeader(http.StatusOK)
	if err := s.runUDPStream(r.Context(), r.Body, w, controller.Flush, controller.SetWriteDeadline); err != nil && r.Context().Err() == nil {
		panic(http.ErrAbortHandler)
	}
}

// Both the HTTP and Bond carriers enforce the same UDP destination, lifetime,
// accounting, queue and source-port policies. Only HTTP owns a response writer.
func (s *Server) runUDPStream(parent context.Context, body io.ReadCloser, w io.Writer, flush func() error, deadline func(time.Time) error) (frameError error) {
	ctx, cancel := context.WithTimeout(parent, udpStreamLifetime)
	defer cancel()
	writerDone := make(chan struct{})
	abortDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(abortDone)
		// A peer that stops reading must not strand the response writer while
		// teardown waits for it. Go H2 and quic-go H3 expose write deadlines.
		_ = body.Close()
		select {
		case <-writerDone:
			// Preserve clean END_STREAM if the writer can exit normally.
		case <-time.After(100 * time.Millisecond):
			_ = deadline(time.Now())
		}
	})
	defer func() {
		// A ResponseWriter cannot be used after the handler returns.
		if !stop() {
			<-abortDone
		}
	}()

	if err := flush(); err != nil {
		close(writerDone)
		return err
	}
	out := make(chan pooledUDPFrame, udpStreamQueued)
	// The request handler remains alive for the whole duplex exchange.
	// Only this goroutine writes/flushes response data.
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-ctx.Done():
				for {
					select {
					case pkt, ok := <-out:
						if !ok {
							return
						}
						pkt.release()
					default:
						return
					}
				}
			case pkt, ok := <-out:
				if !ok {
					return
				}
				if err := writeUDPBatch(w, pkt, out, flush); err != nil {
					cancel()
					return
				}
			}
		}
	}()

	flows := make(map[udpStreamKey]*udpStreamFlow)
	var readers sync.WaitGroup
	defer func() {
		cancel()
		for _, f := range flows {
			_ = f.conn.Close()
		}
		readers.Wait()
		close(out)
		<-writerDone
		for pkt := range out {
			pkt.release()
		}
	}()

	// This handler consumes the packet synchronously; queued replies own
	// pooled buffers that are returned by the writer goroutine.
	scratch := make([]byte, udpproto.MaxDatagram)
	for {
		raw, err := udpproto.ReadFrameInto(body, scratch)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				frameError = err
			}
			return
		} // malformed frames terminate this association
		packet, err := udpproto.Parse(raw)
		if err != nil {
			frameError = err
			return
		}
		if !access.AllowUDP(ctx, false) {
			continue
		}
		key := udpStreamKey{host: packet.Host, port: packet.Port}
		now := time.Now()
		f := flows[key]
		if f != nil && (f.dead.Load() || now.Sub(f.activity()) >= udpFlowIdle) {
			_ = f.conn.Close()
			delete(flows, key)
			f = nil
		}
		if f == nil {
			// Bound DNS resolution and dialing so one slow destination cannot
			// stall the packet reader for all other flows in this association.
			dialCtx, dialCancel := context.WithTimeout(ctx, s.timeout())
			conn, ip, err := s.dialUDPResolved(dialCtx, packet.Host, packet.Port)
			dialCancel()
			if err != nil {
				continue
			}
			// Evict the least recently used destination before admitting one more.
			if len(flows) >= udpStreamFlows {
				var oldestKey udpStreamKey
				var oldest time.Time
				found := false
				for k, candidate := range flows {
					if last := candidate.activity(); !found || last.Before(oldest) {
						oldestKey, oldest = k, last
						found = true
					}
				}
				_ = flows[oldestKey].conn.Close()
				delete(flows, oldestKey)
			}
			header, err := udpproto.EncodeFrameBuffer(udpproto.Packet{Host: ip.String(), Port: packet.Port})
			if err != nil {
				_ = conn.Close()
				continue
			}
			stopFlow := context.AfterFunc(ctx, func() { _ = conn.Close() })
			f = &udpStreamFlow{conn: conn, header: header}
			flows[key] = f
			readers.Add(1)
			go func(flow *udpStreamFlow) {
				defer readers.Done()
				defer stopFlow()
				defer flow.dead.Store(true)
				defer flow.conn.Close()
				for {
					pkt, err := flow.readReply()
					if err != nil {
						return
					}
					if pkt.buf == nil {
						continue
					}
					if !access.AllowUDP(ctx, true) {
						pkt.release()
						continue
					}
					flow.touch()
					select {
					case out <- pkt:
					case <-ctx.Done():
						pkt.release()
						return
					default: // bounded queue; drop instead of blocking a UDP reader
						pkt.release()
					}
				}
			}(f)
		}
		now = f.touch()
		_ = f.conn.SetWriteDeadline(now.Add(min(s.timeout(), 3*time.Second)))
		if _, writeError := f.conn.Write(packet.Data); writeError != nil {
			_ = f.conn.Close()
			delete(flows, key)
		}
	}
}
