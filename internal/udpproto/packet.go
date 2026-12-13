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

// packetOffset validates the wire layout without converting the address to
// a string. Frame readers and writers need validation, not a decoded Packet.
func packetOffset(b []byte) (int, error) {
	if len(b) < 8 || len(b) > MaxDatagram || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return 0, ErrPacket
	}
	var offset int
	switch b[3] {
	case 1:
		offset = 8
	case 4:
		offset = 20
	case 3:
		n := int(b[4])
		offset = 5 + n
		if n == 0 || len(b) < offset+2 || strings.ContainsAny(string(b[5:offset]), "\x00\r\n\t /\\@?#") {
			return 0, ErrPacket
		}
	default:
		return 0, ErrPacket
	}
	if len(b) < offset+2 || binary.BigEndian.Uint16(b[offset:offset+2]) == 0 {
		return 0, ErrPacket
	}
	return offset, nil
}

func Parse(b []byte) (Packet, error) {
	offset, err := packetOffset(b)
	if err != nil {
		return Packet{}, err
	}
	var host string
	switch b[3] {
	case 1:
		host = netip.AddrFrom4([4]byte(b[4:8])).String()
	case 4:
		host = netip.AddrFrom16([16]byte(b[4:20])).String()
	case 3:
		host = string(b[5:offset])
	}
	return Packet{Host: host, Port: binary.BigEndian.Uint16(b[offset : offset+2]), Data: b[offset+2:]}, nil
}

// Encode allocates exactly the capacity required by the complete datagram.
// The returned bytes own their storage, including a copy of the payload.
func Encode(p Packet) ([]byte, error) {
	return encode(p, 0)
}

// EncodeFrameBuffer reserves room for WriteFrameBuffer in the same allocation
// as the owned SOCKS packet. The prefix is outside the MaxDatagram limit.
func EncodeFrameBuffer(p Packet) ([]byte, error) {
	return encode(p, FramePrefixSize)
}

func encode(p Packet, prefix int) ([]byte, error) {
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
	buf := make([]byte, prefix+size)
	b := buf[prefix:]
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
	return buf, nil
}

func (p Packet) Target() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port)))
}
