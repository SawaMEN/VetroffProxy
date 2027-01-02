package tunnel

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/SawaMEN/VetroffProxy/internal/udpproto"
)

func TestUDPReplyPoolAndBurstFlush(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			reply, err := net.DialUDP("udp4", nil, dst.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer reply.Close()
			header, err := udpproto.EncodeFrameBuffer(udpproto.Packet{Host: host, Port: 123})
			if err != nil {
				t.Fatal(err)
			}
			f := &udpStreamFlow{header: header, conn: reply}
			_ = reply.SetReadDeadline(time.Now().Add(2 * time.Second))
			maxSize := udpproto.MaxDatagram + udpproto.FramePrefixSize - len(header)
			out := make(chan pooledUDPFrame, 10)
			sizes := []int{maxSize, 0, 3, 7, 9, 10, 11, 15, 20}
			for i, size := range append(sizes, maxSize+1, 2*maxSize) {
				if _, err := dst.WriteToUDP(bytes.Repeat([]byte{byte(i)}, size), reply.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
				pkt, err := f.readReply()
				if err != nil {
					t.Fatal(err)
				}
				if size > maxSize {
					if pkt.buf != nil {
						pkt.release()
						t.Fatal("oversize packet queued")
					}
					continue
				}
				if pkt.buf == nil {
					t.Fatal("valid packet dropped")
				}
				out <- pkt
			}
			var buf bytes.Buffer
			flushes := 0
			for len(out) > 0 {
				if err := writeUDPBatch(&buf, <-out, out, func() error { flushes++; return nil }); err != nil {
					t.Fatal(err)
				}
			}
			if flushes != 2 {
				t.Fatal("flush count", flushes)
			}
			for i, size := range sizes {
				wire, err := udpproto.ReadFrame(&buf)
				if err != nil {
					t.Fatal(err)
				}
				got, err := udpproto.Parse(wire)
				if err != nil || got.Host != host || got.Port != 123 || !bytes.Equal(got.Data, bytes.Repeat([]byte{byte(i)}, size)) {
					t.Fatal("changed frame", i, err)
				}
			}
			if buf.Len() != 0 {
				t.Fatal("extra data")
			}
		})
	}
}
