// Package udpproto implements bounded SOCKS5 UDP datagrams (RFC 1928).
// It is used for one-shot HTTPS UDP relay, not for native QUIC datagrams.
package udpproto

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const MaxDatagram = 1232

var ErrPacket = errors.New("invalid or fragmented SOCKS5 UDP datagram")

// Packet preserves an original destination hostname for remote resolution.
type Packet struct {
	Host string
	Port uint16
	Data []byte
}

func Parse(b []byte) (Packet, error) {
	if len(b) < 8 || len(b) > MaxDatagram || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return Packet{}, ErrPacket
	}
	var p Packet
	offset := 4
	switch b[3] {
	case 1:
		if len(b) < offset+4+2 {
			return Packet{}, ErrPacket
		}
		a, ok := netip.AddrFromSlice(b[offset : offset+4])
		if !ok {
			return Packet{}, ErrPacket
		}
		p.Host = a.String()
		offset += 4
	case 4:
		if len(b) < offset+16+2 {
			return Packet{}, ErrPacket
		}
		a, ok := netip.AddrFromSlice(b[offset : offset+16])
		if !ok {
			return Packet{}, ErrPacket
		}
		p.Host = a.String()
		offset += 16
	case 3:
		if len(b) < offset+1 {
			return Packet{}, ErrPacket
		}
		n := int(b[offset])
		offset++
		if n == 0 || len(b) < offset+n+2 {
			return Packet{}, ErrPacket
		}
		p.Host = string(b[offset : offset+n])
		if strings.ContainsAny(p.Host, "\x00\r\n\t /\\@?#") {
			return Packet{}, ErrPacket
		}
		offset += n
	default:
		return Packet{}, ErrPacket
	}
	p.Port = binary.BigEndian.Uint16(b[offset : offset+2])
	if p.Port == 0 {
		return Packet{}, ErrPacket
	}
	p.Data = b[offset+2:]
	return p, nil
}

// Encode allocates exactly the capacity required by the complete datagram.
// The returned bytes own their storage, including a copy of the payload.
func Encode(p Packet) ([]byte, error) {
	if p.Port == 0 || len(p.Data) > MaxDatagram {
		return nil, ErrPacket
	}
	addr, err := netip.ParseAddr(p.Host)
	var addressSize int
	var addressType byte
	if err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			addressType, addressSize = 1, 4
		} else {
			addressType, addressSize = 4, 16
		}
	} else {
		if len(p.Host) == 0 || len(p.Host) > 255 || strings.ContainsAny(p.Host, "\x00\r\n\t /\\@?#") {
			return nil, ErrPacket
		}
		addressType, addressSize = 3, 1+len(p.Host)
	}
	size := 4 + addressSize + 2 + len(p.Data)
	if size > MaxDatagram {
		return nil, ErrPacket
	}
	b := make([]byte, size)
	b[3] = addressType
	switch addressType {
	case 1:
		a := addr.As4()
		copy(b[4:], a[:])
	case 4:
		a := addr.As16()
		copy(b[4:], a[:])
	case 3:
		b[4] = byte(len(p.Host))
		copy(b[5:], p.Host)
	}
	offset := 4 + addressSize
	binary.BigEndian.PutUint16(b[offset:], p.Port)
	copy(b[offset+2:], p.Data)
	return b, nil
}

func (p Packet) Target() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
}
