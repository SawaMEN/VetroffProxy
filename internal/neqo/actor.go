//go:build neqo && cgo && linux && (amd64 || (android && arm64))

package neqo

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/congestion"
	"github.com/SawaMEN/VetroffProxy/internal/nsstls"
	"github.com/SawaMEN/VetroffProxy/internal/reality"
)

func (c *connection) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	streams := make(map[uint64]*stream)
	var socket net.Conn
	var e *engine
	var proof *nsstls.QUICScope
	var reader sync.WaitGroup
	announced := false
	connected := false
	fatal := error(errClosed)
	announce := func(err error) {
		if !announced {
			c.readyErr = err
			announced = true
			close(c.ready)
		}
	}
	fail := func(s *stream, err error) {
		s.errorMu.Lock()
		if s.terminalError == nil {
			s.terminalError = err
		}
		s.errorMu.Unlock()
		if !s.headerSeen {
			s.headerSeen = true
			s.headers <- headerResult{err: err}
		}
		if s.pendingRead != nil {
			s.pendingRead.reply <- result{err: err}
			s.pendingRead = nil
		}
		if s.pendingSend != nil {
			s.pendingSend.reply <- result{err: err}
			s.pendingSend = nil
		}

		// A peer reset must also unblock an idle request-body Read. Do not
		// call Close synchronously: it joins the upload worker via this actor.
		go s.Close()
	}
	defer func() {
		if e != nil && socket != nil {
			e.shutdown()
			packet := make([]byte, 65535)
			socket.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
			for range 8 {
				n, _, err := e.output(packet)
				if err != nil || n == 0 {
					break
				}
				if _, err = socket.Write(packet[:n]); err != nil {
					break
				}
			}
		}
		c.cancel()
		if socket != nil {
			socket.Close()
		}
		reader.Wait()
		if e != nil {
			e.close()
		}
		if proof != nil {
			proof.Close()
		}
		announce(fatal)
		for _, s := range streams {
			fail(s, fatal)
		}
		// Free the live-pool slot before announcing done to concurrent
		// connection creators; prevents a capacity spin on an exited actor.
		c.owner.forget(c)
		close(c.done)
	}()
	setup, cancel := context.WithTimeout(c.ctx, c.owner.timeout)
	defer cancel()
	var err error
	dial := c.owner.dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	socket, err = dial(setup, "udp", c.addr)
	if err == nil && (socket == nil || socket.LocalAddr() == nil || socket.RemoteAddr() == nil || socket.RemoteAddr().Network() != "udp") {
		fatal = errors.New("Neqo requires a connected UDP socket")
		return
	}
	if err != nil {
		if c.ctx.Err() != nil {
			fatal = c.ctx.Err()
		} else {
			fatal = &ReachabilityError{Err: err}
		}
		return
	}
	settings := putFields(c.name, socket.LocalAddr().String(), socket.RemoteAddr().String())
	if c.owner.browserProfile != "" {
		settings = append(settings, putFields(c.owner.browserProfile)...)
	}
	if c.owner.congestion != "" {
		settings = append(settings, putFields("cc-v1", c.owner.congestion)...)
	}
	if c.owner.reality != nil {
		proof, err = nsstls.BeginRealityQUIC(c.owner.reality, nil)
		if err != nil {
			fatal = err
			return
		}
		settings = append(settings, putFields(realityMode)...)
	}
	e, err = newEngine(settings)
	if err != nil {
		fatal = err
		return
	}
	cached := c.takeSession()
	if len(cached.token) > 0 {
		if err := e.resume(cached.token); err != nil {
			fatal = err
			return
		}
	}
	packets := make(chan *datagram, 8)
	freePackets := datagramPool()
	readErrors := make(chan error, 1)
	reader.Go(func() {
		for {
			var packet *datagram
			select {
			case packet = <-freePackets:
			case <-c.ctx.Done():
				return
			}
			n, err := socket.Read(packet.data[:])
			if err != nil {
				select {
				case readErrors <- err:
				default:
				}
				return
			}
			if n == 0 {
				freePackets <- packet
				continue
			}
			packet.n = n
			select {
			case packets <- packet:
			case <-c.ctx.Done():
				return
			}
		}
	})
	deadline, _ := setup.Deadline()
	handshake := time.NewTimer(max(time.Nanosecond, time.Until(deadline)))
	defer handshake.Stop()
	timer := time.NewTimer(time.Millisecond)
	defer timer.Stop()
	packetBuffer := make([]byte, 65535)
	metadata := make([]byte, maxMetadata)
	pumpRead := func(s *stream) error {
		cmd := s.pendingRead
		if cmd == nil {
			return nil
		}
		if s.recvFin {
			s.pendingRead = nil
			cmd.reply <- result{fin: true}
			return nil
		}
		n, fin, err := e.read(s.id, cmd.data)
		if err != nil {
			s.pendingRead = nil
			cmd.reply <- result{err: err}
			return err
		}
		if n > 0 || fin {
			s.pendingRead = nil
			s.recvFin = fin
			cmd.reply <- result{n: n, fin: fin}
		}
		return nil
	}
	pumpSend := func(s *stream) error {
		cmd := s.pendingSend
		if cmd == nil {
			return nil
		}
		for len(cmd.data) > 0 {
			n, err := e.send(s.id, cmd.data)
			if err != nil {
				s.pendingSend = nil
				cmd.reply <- result{err: err}
				return err
			}
			if n == 0 {
				return nil
			}
			cmd.data = cmd.data[n:]
		}
		s.pendingSend = nil
		cmd.reply <- result{}
		return nil
	}
	for {
		wait := time.Second
		for range 128 {
			n, ns, err := e.output(packetBuffer)
			if err != nil {
				fatal = err
				return
			}
			if n == 0 {
				wait = time.Duration(ns)
				break
			}
			socket.SetWriteDeadline(time.Now().Add(time.Second))
			if _, err := socket.Write(packetBuffer[:n]); err != nil {
				fatal = err
				if !connected {
					fatal = &ReachabilityError{Err: err}
				}
				return
			}
			wait = time.Nanosecond
		}
		events := false
		for range 256 {
			kind, id, arg, n, err := e.event(metadata)
			if err != nil {
				fatal = err
				return
			}
			if kind == 0 {
				break
			}
			events = true
			s := streams[id]
			switch kind {
			case 1:
				if proof != nil {
					fatal = errProtocol
					return
				}
				if err := c.verify(metadata[:n]); err != nil {
					fatal = err
					return
				}
				if err := e.authenticate(); err != nil {
					fatal = err
					return
				}
			case 2:
				if proof != nil {
					if !proof.Verified() || arg&(1<<16) != 0 || e.reverified() != nil {
						fatal = errProtocol
						return
					}
					c.tlsState = tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true, NegotiatedProtocol: "h3", ServerName: c.name}
				} else if arg&(1<<16) != 0 {
					if len(cached.token) == 0 {
						fatal = errProtocol
						return
					}
					if err := c.verifySession(cached.certificates, true); err != nil {
						fatal = err
						return
					}
					if err := e.reverified(); err != nil {
						fatal = err
						return
					}
				}
				c.tlsState.CipherSuite = uint16(arg)
				connected = true
				handshake.Stop()
				announce(nil)
			case 3:
				if s != nil {
					if err := s.response(metadata[:n], arg&1 != 0, arg&2 != 0); err != nil {
						e.reset(id)
						fail(s, err)
						delete(streams, id)
					}
				}
			case 4:
				if s != nil {
					if pumpRead(s) != nil {
						e.reset(id)
						fail(s, errProtocol)
						delete(streams, id)
					}
				}
			case 5:
				if s != nil {
					if pumpSend(s) != nil {
						e.reset(id)
						fail(s, errProtocol)
						delete(streams, id)
					}
				}
			case 6:
				if s != nil {
					fail(s, StreamResetError(arg))
					delete(streams, id)
				}
			case 7:
				fatal = errClosed
				return
			case 8:
				// HTTP/3 GOAWAY is graceful drain, not a connection
				// error. Existing streams finish; new ones use a
				// separately authenticated QUIC connection.
				c.owner.retire(c)
			case 9:
				c.saveSession(metadata[:n], arg)
			case 10:
				// STOP_SENDING closes only our upload direction. A server
				// may finish a response without consuming the request body.
				// RESET_STREAM (case 6) still fails the response direction.
				if s != nil {
					s.sendStopped = true
					if s.pendingSend != nil {
						s.pendingSend.reply <- result{err: errClosed}
						s.pendingSend = nil
					}
					if s.req.Body != nil {
						go s.req.Body.Close()
					}
				}
			}
		}
		// Authentication and request creation can generate output without another
		// incoming datagram. Never park waiting for the next network input here.
		if events {
			wait = time.Nanosecond
		}
		timer.Reset(max(wait, time.Nanosecond))
		select {
		case <-c.ctx.Done():
			fatal = c.ctx.Err()
			return
		case <-handshake.C:
			if !connected {
				fatal = &ReachabilityError{Err: context.DeadlineExceeded}
				return
			}
		case <-timer.C:
		case err := <-readErrors:
			fatal = err
			if !connected {
				fatal = &ReachabilityError{Err: err}
			}
			return
		case packet := <-packets:
			err := e.input(packet.data[:packet.n])
			// ftn_input borrows synchronously and retains no Go pointers.
			freePackets <- packet
			if err != nil {
				fatal = err
				return
			}
		case cmd := <-c.commands:
			s := cmd.stream
			if cmd.kind == 'o' {
				if err := s.req.Context().Err(); err != nil {
					cmd.reply <- result{err: err}
					continue
				}
				if c.draining.Load() {
					cmd.reply <- result{err: errDraining}
					continue
				}
				if !connected || len(streams) >= maxStreams {
					cmd.reply <- result{err: ErrCapacity}
					continue
				}
				id, err := e.fetch(cmd.data)
				if err != nil {
					cmd.reply <- result{err: err}
					continue
				}
				s.id = id
				streams[id] = s
				cmd.reply <- result{}
				continue
			}
			if streams[s.id] != s {
				cmd.reply <- result{err: errClosed}
				continue
			}
			switch cmd.kind {
			case 'w':
				if s.sendStopped {
					cmd.reply <- result{err: errClosed}
					continue
				}
				if len(cmd.data) == 0 {
					cmd.reply <- result{}
					continue
				}
				if s.pendingSend != nil {
					cmd.reply <- result{err: errProtocol}
					continue
				}
				s.pendingSend = &cmd
				if pumpSend(s) != nil {
					e.reset(s.id)
					fail(s, errProtocol)
					delete(streams, s.id)
				}
			case 'r':
				if s.pendingRead != nil {
					cmd.reply <- result{err: errProtocol}
					continue
				}
				s.pendingRead = &cmd
				if pumpRead(s) != nil {
					e.reset(s.id)
					fail(s, errProtocol)
					delete(streams, s.id)
				}
			case 'f':
				if s.sendStopped {
					cmd.reply <- result{err: errClosed}
					continue
				}
				err := e.fin(s.id)
				cmd.reply <- result{err: err}
				if err != nil {
					fail(s, err)
					delete(streams, s.id)
				}
			case 'a':
				if s.sendStopped {
					cmd.reply <- result{}
					continue
				}
				fallthrough
			case 'x':
				e.reset(s.id)
				fail(s, errClosed)
				delete(streams, s.id)
				cmd.reply <- result{}
			default:
				cmd.reply <- result{err: errProtocol}
			}
		}
	}
}

// Assert that all request bodies follow the net/http close-to-unblock contract.
var _ io.ReadCloser = (*stream)(nil)

// serverActor alone enters the Rust server. Network reads and application
// handlers run independently and cannot block unrelated QUIC streams.
type serverActor struct {
	ctx      context.Context
	engine   *serverEngine
	handler  http.Handler
	ops      chan serverOp
	streams  map[uint64]*serverSlot
	capacity chan struct{}
	workers  sync.WaitGroup
}

type serverSlot struct {
	exchange    *serverExchange
	read, write *serverOp
	readable    bool
	remaining   int64
}

func (a *serverActor) drop(id uint64, reset bool) {
	if reset {
		a.engine.reset(id)
	}
	if slot := a.streams[id]; slot != nil {
		delete(a.streams, id)
		slot.exchange.cancel()
	}
}

func (a *serverActor) accept(id uint64, fin bool, buf []byte) {
	peer, state, meta, err := a.engine.request(buf)
	if err != nil {
		a.engine.reset(id)
		return
	}
	ctx, cancel := context.WithCancel(a.ctx)
	s := &serverExchange{id: id, ctx: ctx, cancel: cancel, ops: a.ops, closed: make(chan struct{})}
	req, err := serverRequest(meta, s, fin, peer, state)
	if err != nil {
		cancel()
		a.engine.reset(id)
		return
	}
	select {
	case a.capacity <- struct{}{}:
	default:
		cancel()
		a.engine.reset(id)
		return
	}
	a.streams[id] = &serverSlot{exchange: s, remaining: req.ContentLength}
	a.workers.Go(func() {
		defer func() { <-a.capacity }()
		s.serve(a.ctx, a.handler, req)
	})
}

func (a *serverActor) pumpRead(slot *serverSlot) {
	op := slot.read
	if op == nil || !slot.readable {
		return
	}
	n, fin, err := a.engine.read(op.id, op.data)
	if err == nil && n == 0 && !fin {
		slot.readable = false
		return
	}
	if slot.remaining >= 0 {
		slot.remaining -= int64(n)
		if slot.remaining < 0 || (fin && slot.remaining != 0) {
			err = errProtocol
		}
	}
	slot.read = nil
	if err != nil {
		a.drop(op.id, true)
		return
	}
	op.reply <- result{n: n, fin: fin}
}

func (a *serverActor) pumpWrite(slot *serverSlot) {
	op := slot.write
	if op == nil {
		return
	}
	n, err := a.engine.send(op.id, op.data)
	if err != nil {
		a.drop(op.id, true)
		return
	}
	if n > 0 {
		slot.write = nil
		op.reply <- result{n: n}
	}
}

func (a *serverActor) command(op serverOp) {
	slot := a.streams[op.id]
	if slot == nil {
		return // Its canceled context has already released the caller.
	}
	switch op.kind {
	case 'h':
		if err := a.engine.headers(op.id, op.data); err != nil {
			a.drop(op.id, true)
		} else {
			op.reply <- result{}
		}
	case 'r':
		if slot.read != nil {
			a.drop(op.id, true)
			return
		}
		slot.read = &op
		a.pumpRead(slot)
	case 'w':
		if slot.write != nil {
			a.drop(op.id, true)
			return
		}
		slot.write = &op
		a.pumpWrite(slot)
	case 'f':
		a.drop(op.id, a.engine.fin(op.id) != nil)
	default:
		a.drop(op.id, true)
	}
}

func (a *serverActor) events(buf []byte) (bool, error) {
	for i := range 128 {
		kind, id, fin, n, err := a.engine.event(buf)
		if err != nil || kind == 0 {
			// A read, write or reset can queue output after the last poll.
			return i != 0, err
		}
		slot := a.streams[id]
		switch kind {
		case 1:
			a.accept(id, fin, buf[:n])
		case 2:
			if slot != nil {
				slot.readable = true
				a.pumpRead(slot)
			}
		case 3:
			if slot != nil {
				a.pumpWrite(slot)
			}
		case 4:
			a.drop(id, false)
		default:
			return false, errProtocol
		}
	}
	return true, nil
}

// Keep each previous token until the last native connection using it has
// retired, including handshakes which had not reached HTTP when reloaded.
type serverKeys struct {
	config  *tls.Config
	pair    *tls.Certificate
	current *nsstls.ServerIdentity
	old     []*nsstls.ServerIdentity
	paused  bool
}

func (k *serverKeys) certificate() (*tls.Certificate, error) {
	if k.config.GetCertificate != nil {
		return k.config.GetCertificate(&tls.ClientHelloInfo{})
	}
	if len(k.config.Certificates) == 1 {
		return &k.config.Certificates[0], nil
	}
	return nil, errors.New("Neqo requires a single server certificate")
}

func (k *serverKeys) refresh(e *serverEngine) error {
	cert, err := k.certificate()
	if err != nil || cert == nil {
		// Expired or unavailable: leave established streams intact.
		if !k.paused {
			k.paused = true
			return e.setIdentity("")
		}
		return nil
	}
	if cert == k.pair {
		if k.paused {
			k.paused = false
			return e.setIdentity(k.current.Nickname())
		}
		return nil
	}
	next, err := nsstls.RegisterServerIdentity(cert)
	if err != nil {
		return err
	}
	if err := e.setIdentity(next.Nickname()); err != nil {
		return errors.Join(err, next.Close())
	}
	k.old = append(k.old, k.current)
	k.current, k.pair, k.paused = next, cert, false
	return k.collect(e)
}

func (k *serverKeys) collect(e *serverEngine) error {
	live := k.old[:0]
	var err error
	for _, identity := range k.old {
		if e != nil && e.usesIdentity(identity.Nickname()) {
			live = append(live, identity)
		} else if closeErr := identity.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
			live = append(live, identity)
		}
	}
	clear(k.old[len(live):])
	k.old = live
	return err
}

// ServeHTTP3 borrows the packet socket. Context cancellation interrupts all
// pending I/O and waits for handlers before releasing the certificate tokens.
func ServeHTTP3(parent context.Context, conn net.PacketConn, config *tls.Config, limit int, cc string, handler http.Handler) error {
	return serveHTTP3(parent, conn, config, nil, limit, cc, handler)
}

func ServeRealityHTTP3(parent context.Context, conn net.PacketConn, identity *reality.Server, limit int, cc string, handler http.Handler) error {
	if identity == nil || identity.Name() == "" {
		return reality.ErrConfig
	}
	return serveHTTP3(parent, conn, &tls.Config{SessionTicketsDisabled: true}, identity, limit, cc, handler)
}

func serveHTTP3(parent context.Context, conn net.PacketConn, config *tls.Config, identity *reality.Server, limit int, cc string, handler http.Handler) (retErr error) {
	if err := congestion.ValidateQUIC(cc, "neqo"); err != nil {
		return err
	}
	if parent == nil || conn == nil || config == nil || limit < 1 || handler == nil {
		return errors.New("invalid Neqo HTTP/3 server arguments")
	}
	if config.GetConfigForClient != nil || config.ClientAuth != tls.NoClientCert ||
		config.VerifyConnection != nil || config.VerifyPeerCertificate != nil ||
		config.MinVersion > tls.VersionTLS13 || (config.MaxVersion != 0 && config.MaxVersion < tls.VersionTLS13) {
		return errors.New("unsupported Neqo server TLS policy")
	}
	if err := parent.Err(); err != nil {
		return err
	}
	socket, err := makeServerSocket(conn)
	if err != nil {
		return err
	}
	keys := &serverKeys{config: config.Clone()}
	var nickname string
	if identity == nil {
		keys.pair, err = keys.certificate()
		if err != nil {
			return err
		}
		if keys.pair == nil {
			return errors.New("missing Neqo server certificate")
		}
		keys.current, err = nsstls.RegisterServerIdentity(keys.pair)
		if err != nil {
			return err
		}
		defer func() {
			retErr = errors.Join(retErr, keys.collect(nil), keys.current.Close())
		}()

		nickname = keys.current.Nickname()
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if identity != nil {
		proof, err := nsstls.BeginRealityQUIC(nil, identity)
		if err != nil {
			return err
		}
		defer proof.Close()
	}
	limit = min(limit, 512)
	engine, err := startServerEngine(nickname, socket.bound.String(), limit, identity != nil, congestion.Canonical(cc))
	if err != nil {
		return err
	}
	defer engine.close()
	ctx, cancel := context.WithCancel(parent)
	a := &serverActor{
		ctx: ctx, engine: engine, handler: handler, ops: make(chan serverOp, 64),
		streams: make(map[uint64]*serverSlot), capacity: make(chan struct{}, min(1024, limit*maxStreams)),
	}
	free, input := datagramPool(), make(chan serverPacket, 8)
	var reader sync.WaitGroup
	reader.Go(func() { socket.receive(ctx, free, input) })
	out, meta := make([]byte, 65535), make([]byte, maxHeaders)
	defer func() {
		cancel()
		_ = conn.SetDeadline(time.Now())
		reader.Wait()
		engine.shutdown()
		_ = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		for range 64 {
			n, remote, local, _, err := engine.output(out)
			if err != nil || n == 0 || socket.send(out[:n], remote, local) != nil {
				break
			}
		}
		_ = conn.SetDeadline(time.Time{})
		done := make(chan struct{})
		go func() { a.workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			retErr = errors.Join(retErr, ErrServerShutdown)
		}
	}()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	reap := time.NewTicker(time.Second)
	defer reap.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Bound work per tick. The first call always consumes the immediate
		// reply from process(input); never feed a second packet before it.
		delay := time.Nanosecond
		for range 64 {
			n, remote, local, wait, err := engine.output(out)
			if err != nil {
				return err
			}
			if n == 0 {
				delay = time.Duration(wait)
				break
			}
			if err := socket.send(out[:n], remote, local); err != nil {
				return err
			}
		}
		more, err := a.events(meta)
		if err != nil {
			return err
		}
		if more {
			delay = time.Nanosecond
		}
		timer.Reset(max(time.Nanosecond, delay))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		case <-reap.C:
			if err := keys.collect(engine); err != nil {
				return err
			}
		case op := <-a.ops:
			a.command(op)
		case p := <-input:
			if p.err != nil {
				return p.err
			}
			// A new QUIC connection requires a long-header Initial. The
			// certificate store publishes immutable pairs atomically.
			if p.packet.data[0]&0x80 != 0 && keys.config.GetCertificate != nil {
				if err := keys.refresh(engine); err != nil {
					return err
				}
			}
			err := engine.input(p.remote, p.local, p.packet.data[:p.packet.n])
			free <- p.packet
			if err != nil {
				return err
			}
		}
	}
}
