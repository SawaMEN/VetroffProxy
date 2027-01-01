package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	vetroff "github.com/SawaMEN/VetroffProxy"
	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

// NeckoBackend attaches to a host-owned authenticated loopback listener.
// It does not start Gecko, change Android routes, or qualify VPN traffic.
type NeckoBackend struct {
	listen string
	token  string
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	mu     sync.Mutex
	active map[*neckoConn]struct{}
	closed bool
	once   sync.Once
	setup  sync.WaitGroup
}

// NewNeckoBackend accepts only a numeric loopback port and the private
// 128-bit token issued by the host. The remote connection remains in Necko.
func NewNeckoBackend(port int, token string, maxConnections int) (*NeckoBackend, error) {
	if port < 1 || port > 65535 || len(token) != 32 || maxConnections < 1 || maxConnections > 128 {
		return nil, errors.New("invalid Necko IPC configuration")
	}
	decoded, err := hex.DecodeString(token)
	if err != nil || hex.EncodeToString(decoded) != token {
		return nil, errors.New("invalid Necko IPC configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &NeckoBackend{
		listen: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), token: token,
		ctx: ctx, cancel: cancel, slots: make(chan struct{}, maxConnections),
		active: make(map[*neckoConn]struct{}),
	}, nil
}

var _ Backend = (*NeckoBackend)(nil)

// Embed TCPConn to preserve half-close and deadlines for the TUN relay.
type neckoConn struct {
	*net.TCPConn
	owner *NeckoBackend
	once  sync.Once
}

func (c *neckoConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.TCPConn.Close()
		c.owner.mu.Lock()
		delete(c.owner.active, c)
		c.owner.mu.Unlock()
		<-c.owner.slots
	})
	return err
}

func (b *NeckoBackend) Close() error {
	b.once.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.cancel()
		conns := make([]*neckoConn, 0, len(b.active))
		for c := range b.active {
			conns = append(conns, c)
		}
		b.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		// No new setup can be admitted after closed is set under mu.
		b.setup.Wait()
	})
	return nil
}

func writeIPC(w io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (b *NeckoBackend) authenticate(c net.Conn) error {
	var reply [2]byte
	if err := writeIPC(c, []byte{5, 1, 2}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{5, 2} {
		return errors.New("Necko IPC method rejected")
	}
	auth := append([]byte{1, 7}, "vetroff"...)
	auth = append(auth, byte(len(b.token)))
	auth = append(auth, b.token...)
	if err := writeIPC(c, auth); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{1, 0} {
		return errors.New("Necko IPC authentication rejected")
	}
	return nil
}

// Setup cancellation owns only this socket. Once established, the backend
// owns it until the caller closes it or the backend shuts down.
func (b *NeckoBackend) connect(ctx context.Context, request []byte, reply func(io.Reader) error) (_ *neckoConn, resultErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Serialize admission with Close so Wait cannot race a new Add.
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !take(b.slots) {
		b.mu.Unlock()
		return nil, vetroff.ErrCapacity
	}
	b.setup.Add(1)
	b.mu.Unlock()
	defer b.setup.Done()
	slotOwned := true
	defer func() {
		if slotOwned {
			<-b.slots
		}
	}()
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stopOwner := context.AfterFunc(b.ctx, cancel)
	defer stopOwner()
	// A socket closed by cancellation may report EOF or a generic IPC
	// failure. Preserve the actual owner/caller cancellation reason.
	defer func() {
		if resultErr != nil {
			switch {
			case b.ctx.Err() != nil:
				resultErr = net.ErrClosed
			case ctx.Err() != nil:
				resultErr = ctx.Err()
			case setup.Err() != nil:
				resultErr = setup.Err()
			}
		}
	}()
	raw, err := (&net.Dialer{}).DialContext(setup, "tcp4", b.listen)
	if err != nil {
		return nil, err
	}
	c := &neckoConn{TCPConn: raw.(*net.TCPConn), owner: b}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	b.active[c] = struct{}{}
	slotOwned = false
	b.mu.Unlock()
	keep := false
	defer func() {
		if !keep {
			_ = c.Close()
		}
	}()
	deadline, _ := setup.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	stopSetup := context.AfterFunc(setup, func() { _ = c.Close() })
	defer stopSetup()
	if err := b.authenticate(c); err != nil {
		return nil, err
	}
	if request != nil {
		if err := writeIPC(c, request); err != nil {
			return nil, err
		}
		if err := reply(c); err != nil {
			return nil, err
		}
	}
	if !stopSetup() || setup.Err() != nil {
		if err := setup.Err(); err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
	if b.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	keep = true
	return c, nil
}

// Check authenticates the local listener only. It never dials a destination.
func (b *NeckoBackend) Check(ctx context.Context) error {
	c, err := b.connect(ctx, nil, nil)
	if err != nil {
		return err
	}
	return c.Close()
}

func numericPacket(address string, payload []byte) ([]byte, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || target.Port() == 0 || target.Addr().Zone() != "" {
		return nil, errors.New("invalid numeric Necko destination")
	}
	ip := target.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip == ipv4Broadcast {
		return nil, errors.New("invalid numeric Necko destination")
	}
	return udpproto.Encode(udpproto.Packet{
		Host: ip.String(), Port: target.Port(), Data: payload,
	})
}

func numericFrameBuffer(address string, payload []byte) ([]byte, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || target.Port() == 0 || target.Addr().Zone() != "" {
		return nil, errors.New("invalid numeric Necko destination")
	}
	ip := target.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip == ipv4Broadcast {
		return nil, errors.New("invalid numeric Necko destination")
	}
	return udpproto.EncodeFrameBuffer(udpproto.Packet{
		Host: ip.String(), Port: target.Port(), Data: payload,
	})
}

func readConnectReply(r io.Reader) error {
	var reply [4]byte
	if _, err := io.ReadFull(r, reply[:]); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 {
		return errors.New("Necko CONNECT rejected")
	}
	size := 0
	switch reply[3] {
	case 1:
		size = 4
	case 4:
		size = 16
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return err
		}
		size = int(length[0])
	}
	if size == 0 {
		return errors.New("invalid Necko CONNECT reply")
	}
	_, err := io.CopyN(io.Discard, r, int64(size+2))
	return err
}

func (b *NeckoBackend) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, net.UnknownNetworkError(network)
	}
	request, err := numericPacket(address, nil)
	if err != nil {
		return nil, err
	}
	request[0], request[1] = 5, 1
	conn, err := b.connect(ctx, request, readConnectReply)
	if err != nil {
		// A typed nil *neckoConn is not a nil net.Conn interface.
		return nil, err
	}
	return conn, nil
}

var errNeckoUDPRejected = errors.New("Necko UDP stream rejected")

// A rejected private UDP operation is distinct from a broken IPC connection.
type neckoDatagrams struct {
	conn  *neckoConn
	stop  func() bool
	read  sync.Mutex
	write sync.Mutex
}

func (b *NeckoBackend) OpenDatagrams(ctx context.Context) (DatagramStream, error) {
	c, err := b.connect(ctx, []byte{5, 0xf1, 0, 0}, func(r io.Reader) error {
		var reply [4]byte
		if _, err := io.ReadFull(r, reply[:]); err != nil {
			return err
		}
		if reply != [4]byte{5, 0, 0, 0} {
			return errNeckoUDPRejected
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s := &neckoDatagrams{conn: c, stop: context.AfterFunc(ctx, func() { _ = c.Close() })}
	if err := ctx.Err(); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *neckoDatagrams) Close() error {
	s.stop()
	return s.conn.Close()
}

// A canceled or partial frame is terminal: no replay, resynchronization,
// single-shot downgrade or direct UDP fallback.
func (s *neckoDatagrams) operate(ctx context.Context, deadline func(time.Time) error, work func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.conn.Close() })
	defer stop()
	at, _ := ctx.Deadline()
	if err := deadline(at); err != nil {
		_ = s.conn.Close()
		return err
	}
	err := work()
	if err != nil || !stop() || ctx.Err() != nil {
		_ = s.conn.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		return net.ErrClosed
	}
	return nil
}

func (s *neckoDatagrams) Send(ctx context.Context, d vetroff.Datagram) error {
	frame, err := numericFrameBuffer(d.Address, d.Payload)
	if err != nil {
		return err
	}
	s.write.Lock()
	defer s.write.Unlock()
	return s.operate(ctx, s.conn.SetWriteDeadline, func() error {
		return udpproto.WriteFrameBuffer(s.conn, frame)
	})
}

func (s *neckoDatagrams) Receive(ctx context.Context) (d vetroff.Datagram, err error) {
	s.read.Lock()
	defer s.read.Unlock()
	err = s.operate(ctx, s.conn.SetReadDeadline, func() error {
		wire, err := udpproto.ReadFrame(s.conn)
		if err != nil {
			return err
		}
		packet, err := udpproto.Parse(wire)
		if err != nil {
			return err
		}
		d = vetroff.Datagram{Address: packet.Target(), Payload: packet.Data}
		return nil
	})
	if err != nil {
		return vetroff.Datagram{}, err
	}
	return d, nil
}
