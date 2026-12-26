package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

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
	conn net.Conn
	ip   string
	port uint16
	last time.Time // Owned only by the stream request reader.
	dead atomic.Bool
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
	out := make(chan []byte, udpStreamQueued)
	// The request handler remains alive for the whole duplex exchange.
	// Only this goroutine writes/flushes response data.
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-ctx.Done():
				return
			case pkt, ok := <-out:
				if !ok {
					return
				}
				if err := udpproto.WriteFrameBuffer(w, pkt); err != nil {
					cancel()
					return
				}
				if err := flush(); err != nil {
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
	}()

	// This handler consumes the packet synchronously; queued replies own
	// separate allocations, so the receive scratch never crosses goroutines.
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
		key := udpStreamKey{host: packet.Host, port: packet.Port}
		now := time.Now()
		f := flows[key]
		if f != nil && (f.dead.Load() || now.Sub(f.last) >= udpFlowIdle) {
			_ = f.conn.Close()
			delete(flows, key)
			f = nil
		}
		if f == nil {
			ip, err := s.resolveUDP(ctx, packet.Host) // Filter + pin DNS before dial.
			if err != nil {
				continue
			}
			// Evict the least recently used destination before admitting one more.
			if len(flows) >= udpStreamFlows {
				var oldestKey udpStreamKey
				var oldest time.Time
				found := false
				for k, candidate := range flows {
					if !found || candidate.last.Before(oldest) {
						oldestKey, oldest = k, candidate.last
						found = true
					}
				}
				_ = flows[oldestKey].conn.Close()
				delete(flows, oldestKey)
			}
			dest := net.JoinHostPort(ip.String(), strconv.Itoa(int(packet.Port)))
			conn, err := s.dialUDPTarget(ctx, dest)
			if err != nil {
				continue
			}
			// Start activity deadlines after resolution and dial. One cancel
			// hook covers all sends and receives for this destination.
			now = time.Now()
			stopFlow := context.AfterFunc(ctx, func() { _ = conn.Close() })
			f = &udpStreamFlow{conn: conn, ip: ip.String(), port: packet.Port, last: now}
			flows[key] = f
			readers.Add(1)
			go func(flow *udpStreamFlow) {
				defer readers.Done()
				defer stopFlow()
				defer flow.dead.Store(true)
				defer flow.conn.Close()
				buf := make([]byte, udpproto.MaxDatagram+1)
				for {
					n, err := flow.conn.Read(buf)
					if err != nil {
						return
					}
					raw, err := udpproto.EncodeFrameBuffer(udpproto.Packet{
						Host: flow.ip, Port: flow.port, Data: buf[:n],
					})
					if err != nil {
						continue
					}
					select {
					case out <- raw:
					case <-ctx.Done():
						return
					default: // bounded queue; drop instead of blocking a UDP reader
					}
				}
			}(f)
		}
		f.last = now
		_ = f.conn.SetReadDeadline(now.Add(udpFlowIdle))
		_ = f.conn.SetWriteDeadline(now.Add(min(s.timeout(), 3*time.Second)))
		if _, writeError := f.conn.Write(packet.Data); writeError != nil {
			_ = f.conn.Close()
			delete(flows, key)
		}
	}
}
