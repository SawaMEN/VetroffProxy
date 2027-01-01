package tunnel

import (
	"context"
	"io"
	"net"

	"github.com/SawaMEN/VetroffProxy/internal/bond"
)

func (c *Client) bondMode() bond.Mode {
	switch c.paddingMode() {
	case paddingVersion:
		return bond.Initial
	case adaptivePaddingVersion:
		return bond.Adaptive
	case combinedPaddingVersion:
		return bond.InitialAdaptive
	default:
		return bond.Plain
	}
}

// Apply framing to the reassembled byte stream, never to individual retries.
// The two pipes preserve TCP half-close and bound buffering independently of
// the number of lanes. They are unblocked by session shutdown or revocation.
type framedExit struct {
	net.Conn
	upload   *io.PipeWriter
	download *io.PipeReader
	cancel   context.CancelFunc
}

func (f *framedExit) Write(p []byte) (int, error) { return f.upload.Write(p) }
func (f *framedExit) Read(p []byte) (int, error)  { return f.download.Read(p) }
func (f *framedExit) CloseWrite() error           { return f.upload.Close() }
func (f *framedExit) Close() error {
	f.cancel()
	_ = f.upload.Close()
	_ = f.download.Close()
	return f.Conn.Close()
}

func (s *Server) paddedBondConn(parent context.Context, conn net.Conn, mode string) net.Conn {
	ctx, cancel := context.WithCancel(parent)
	up, upload := io.Pipe()
	download, down := io.Pipe()
	f := &framedExit{Conn: conn, upload: upload, download: download, cancel: cancel}
	reader, writer := paddedStreams(ctx, mode, up, down, s.TimingJitter, s.AdaptiveFragmentation, s.TrafficShaping)
	go func() {
		defer up.Close()
		_, err := fastCopy(conn, reader)
		if err == nil {
			if tcp, ok := conn.(interface{ CloseWrite() error }); ok {
				err = tcp.CloseWrite()
			}
		}
		if err != nil {
			_ = down.CloseWithError(err)
			_ = f.Close()
		}
	}()
	go func() {
		_, err := fastCopy(writer, conn)
		_ = down.CloseWithError(err)
	}()
	return f
}

// A persistent UDP v2 association has a single exit socket per destination.
// The Bond sequence window deduplicates retransmitted blocks before decoding.
func (s *Server) bondUDP(parent context.Context) (net.Conn, error) {
	if !s.EnableUDP {
		return nil, ErrUDPDisabled
	}
	stream, peer := net.Pipe()
	go func() {
		defer peer.Close()
		_ = s.runUDPStream(parent, peer, peer, func() error { return nil }, peer.SetWriteDeadline)
	}()
	return stream, nil
}

func (c *Client) openBondUDP(parent context.Context) (*udpStream, error) {
	carrier := c.bondClient
	if c.bondDiscovery != nil {
		var err error
		carrier, err = c.discoveredBond(parent)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(parent)
	stream, err := carrier.OpenMode(ctx, "", bond.UDPStream)
	if err != nil {
		cancel()
		return nil, err
	}
	return &udpStream{writer: stream, response: stream, cancel: cancel}, nil
}
