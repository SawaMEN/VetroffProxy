package access

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
)

// Dial counts destination sockets (including DNS/dial time), not HTTP carriers.
// The callback returns a raw socket; this wrapper preserves TCP half-close.
func Dial(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	// A dial context often has a shorter deadline than the established
	// connection. Check it at admission and at hand-off; do not attach it as
	// a lifetime cancellation hook after a successful dial.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := from(ctx)
	if g == nil {
		return dial(ctx)
	}
	c := g.owner
	c.mu.Lock()
	a := g.account
	if c.closed || c.failed || g.ctx.Err() != nil {
		c.mu.Unlock()
		return nil, ErrDenied
	}
	if a.tunnels >= g.config.MaxTunnels {
		c.mu.Unlock()
		return nil, ErrLimited
	}
	a.tunnels++
	c.mu.Unlock()
	release := func() { c.mu.Lock(); a.tunnels--; c.mu.Unlock() }
	conn, err := dial(ctx)
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		release()
		return nil, err
	}
	if conn == nil {
		release()
		return nil, ErrDenied
	}
	// A custom dialer may return a socket even after ctx cancellation or
	// a credential rotation. Never hand such a socket to the caller.
	c.mu.Lock()
	revoked := c.closed || c.failed || g.ctx.Err() != nil
	c.mu.Unlock()
	if revoked {
		_ = conn.Close()
		release()
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		release()
		return nil, err
	}
	packet := conn.LocalAddr() != nil && strings.HasPrefix(conn.LocalAddr().Network(), "udp")
	w := &meteredConn{Conn: conn, g: g, release: release, packet: packet}
	stop := context.AfterFunc(g.ctx, func() { w.Close() })
	w.stopMu.Lock()
	if w.closed {
		stop()
	} else {
		w.stop = stop
	}
	w.stopMu.Unlock()
	// A revocation during installation can race the AfterFunc callback.
	// Explicit rejection prevents publishing a revoked socket in that gap.
	if g.ctx.Err() != nil {
		_ = w.Close()
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		_ = w.Close()
		return nil, err
	}
	return w, nil
}

type meteredConn struct {
	net.Conn
	g                       *grant
	release                 func()
	packet                  bool
	once                    sync.Once
	stop                    func() bool
	readMu, writeMu, stopMu sync.Mutex
	closed                  bool
}

func (w *meteredConn) Close() error {
	err := w.Conn.Close()
	w.once.Do(func() {
		w.stopMu.Lock()
		w.closed = true
		stop := w.stop
		w.stopMu.Unlock()
		if stop != nil {
			stop()
		}
		w.release()
	})
	return err
}
func (w *meteredConn) CloseWrite() error {
	if c, ok := w.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}

// ensureAvailableLocked tops up a.available from the account's remaining quota.
// When durable persistence is configured, disk fsync runs under c.persistMu
// with c.mu released so unrelated accounts and in-memory I/O never stall.
// Callers must hold c.mu on entry; c.mu is ALWAYS held on return.
func (g *grant) ensureAvailableLocked(need int64) error {
	c := g.owner
	a := g.account
	remaining := func() int64 {
		if g.config.QuotaBytes > 0 {
			return g.config.QuotaBytes - a.charged - a.pending
		}
		return int64(1<<62) - a.charged - a.pending
	}
	rem := remaining()
	if a.available >= need || rem <= 0 {
		return nil
	}
	if c.statePath == "" {
		add := min(reservation-a.available, rem)
		if add > 0 {
			a.charged += add
			a.available += add
		}
		return nil
	}
	// Release c.mu before acquiring persistMu to preserve global lock order
	// (persistMu -> mu).
	c.mu.Unlock()
	c.persistMu.Lock()
	defer c.persistMu.Unlock()
	c.mu.Lock()
	if c.failed {
		return ErrState
	}
	if c.closed || g.ctx.Err() != nil {
		return ErrDenied
	}
	rem = remaining()
	if a.available >= need || rem <= 0 {
		return nil
	}
	add := min(reservation-a.available, rem)
	if add <= 0 {
		return nil
	}
	a.pending += add
	l := ledger{Version: 1, Charged: make(map[string]int64, len(c.accounts))}
	for id, acc := range c.accounts {
		l.Charged[id] = acc.charged + acc.pending
	}
	statePath := c.statePath
	c.mu.Unlock()

	data, err := json.Marshal(l)
	if err == nil {
		err = atomicWrite(statePath, data)
	}

	c.mu.Lock()
	a.pending -= add
	if err != nil {
		c.failed = true
		for _, user := range c.users {
			user.cancel()
		}
		return ErrState
	}
	a.charged += add
	a.available += add
	return nil
}

func (g *grant) reserveWrite(n int, atomicPacket bool) (int, error) {
	c := g.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	a := g.account
	if c.failed {
		return 0, ErrState
	}
	if c.closed || g.ctx.Err() != nil {
		return 0, ErrDenied
	}
	if !atomicPacket && n > 32<<10 {
		n = 32 << 10
	}
	if n == 0 {
		return 0, nil
	}
	if err := g.ensureAvailableLocked(int64(n)); err != nil {
		return 0, err
	}
	if c.failed {
		return 0, ErrState
	}
	if c.closed || g.ctx.Err() != nil {
		return 0, ErrDenied
	}
	allowed := a.available
	if g.config.QuotaBytes > 0 {
		allowed = min(allowed, max(0, g.config.QuotaBytes-(a.charged-a.available)))
	}
	if atomicPacket {
		if allowed < int64(n) {
			if a.inflight == 0 && allowed == 0 {
				g.cancel()
			}
			return 0, ErrQuota
		}
	} else {
		n = int(min(int64(n), allowed))
		if n == 0 {
			if a.inflight == 0 {
				g.cancel()
			}
			return 0, ErrQuota
		}
	}
	a.available -= int64(n)
	a.inflight += int64(n)
	return n, nil
}

func (g *grant) settleWrite(reserved, n int) {
	c := g.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	a := g.account
	a.inflight -= int64(reserved)
	a.available += int64(reserved - n)
	a.used += int64(n)
	if g.config.QuotaBytes > 0 && a.charged-a.available >= g.config.QuotaBytes && a.inflight == 0 {
		g.cancel()
	}
}

// readLimit checks quota availability before a potentially blocking Read
// without deducting speculative bytes from a.available. This prevents idle
// blocked reads from starving concurrent writes or new requests on small
// quotas, and avoids truncating UDP datagrams into undersized buffers.
func (g *grant) readLimit(want int, packet bool) (int, error) {
	c := g.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	a := g.account
	if c.failed {
		return 0, ErrState
	}
	if c.closed || g.ctx.Err() != nil {
		return 0, ErrDenied
	}
	if want == 0 {
		return 0, nil
	}
	if g.config.QuotaBytes > 0 {
		remaining := g.config.QuotaBytes - (a.charged - a.available)
		if remaining <= 0 {
			if a.inflight == 0 {
				g.cancel()
			}
			return 0, ErrQuota
		}
		if !packet {
			want = int(min(int64(want), 32<<10, remaining))
		}
		return want, nil
	}
	if !packet && want > 32<<10 {
		want = 32 << 10
	}
	return want, nil
}

// chargeRead durably accounts for bytes actually received before exposing them
// to the caller, clamping TCP reads or dropping over-quota UDP datagrams.
func (g *grant) chargeRead(got int, packet bool) (int, error) {
	c := g.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	a := g.account
	if c.failed {
		return 0, ErrState
	}
	if c.closed || g.ctx.Err() != nil {
		return 0, ErrDenied
	}
	if got <= 0 {
		return 0, nil
	}
	if err := g.ensureAvailableLocked(int64(got)); err != nil {
		return 0, err
	}
	if c.failed {
		return 0, ErrState
	}
	if c.closed || g.ctx.Err() != nil {
		return 0, ErrDenied
	}
	allowed := a.available
	if g.config.QuotaBytes > 0 {
		allowed = min(allowed, max(0, g.config.QuotaBytes-(a.charged-a.available)))
	}
	if packet {
		if allowed < int64(got) {
			if a.inflight == 0 && allowed == 0 {
				g.cancel()
			}
			return 0, ErrQuota
		}
		a.available -= int64(got)
		a.used += int64(got)
		if g.config.QuotaBytes > 0 && a.charged-a.available >= g.config.QuotaBytes && a.inflight == 0 {
			g.cancel()
		}
		return got, nil
	}
	admitted := int(min(int64(got), allowed))
	if admitted > 0 {
		a.available -= int64(admitted)
		a.used += int64(admitted)
	}
	if g.config.QuotaBytes > 0 && a.charged-a.available >= g.config.QuotaBytes && a.inflight == 0 {
		g.cancel()
	}
	if admitted < got {
		return admitted, ErrQuota
	}
	return admitted, nil
}

func (w *meteredConn) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	n, err := w.g.readLimit(len(p), w.packet)
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	got, readErr := w.Conn.Read(p[:n])
	if got > 0 {
		admitted, chargeErr := w.g.chargeRead(got, w.packet)
		if chargeErr != nil {
			return admitted, chargeErr
		}
		return admitted, readErr
	}
	return 0, readErr
}

func (w *meteredConn) Write(p []byte) (int, error) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.packet {
		n, err := w.g.reserveWrite(len(p), true)
		if err != nil {
			return 0, err
		}
		sent, err := w.Conn.Write(p[:n])
		w.g.settleWrite(n, sent)
		if err != nil {
			return sent, err
		}
		if sent != n {
			return sent, io.ErrShortWrite
		}
		return sent, nil
	}
	total := 0
	for len(p) > 0 {
		n, err := w.g.reserveWrite(len(p), false)
		if err != nil {
			return total, err
		}
		sent, err := w.Conn.Write(p[:n])
		w.g.settleWrite(n, sent)
		total += sent
		p = p[sent:]
		if err != nil {
			return total, err
		}
		if sent != n {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
