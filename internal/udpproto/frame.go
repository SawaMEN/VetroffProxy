package udpproto

import (
	"encoding/binary"
	"errors"
	"io"
)

// Stream frames are length-prefixed RFC 1928 SOCKS5 UDP packets.
// The v2 streaming endpoint is distinct from the existing single-shot v1 endpoint.
// No implicit framing, fragmentation or in-band downgrade is allowed.
const FramePrefixSize = 2

var ErrFrame = errors.New("invalid UDP stream frame")

func ReadFrame(r io.Reader) ([]byte, error) {
	return ReadFrameInto(r, nil)
}

// ReadFrameInto reuses caller-owned scratch capacity when sufficient. The
// returned bytes may alias scratch and are valid until it is reused. Callers
// transferring ownership to another goroutine must use ReadFrame or copy.
func ReadFrameInto(r io.Reader, scratch []byte) ([]byte, error) {
	// The length is consumed before reading the packet, so synchronous
	// readers can reuse the same storage even for the two-byte prefix.
	var header []byte
	if cap(scratch) >= FramePrefixSize {
		header = scratch[:FramePrefixSize]
	} else {
		header = make([]byte, FramePrefixSize)
	}
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header))
	if size == 0 || size > MaxDatagram {
		return nil, ErrFrame
	}
	var data []byte
	if cap(scratch) >= size {
		data = scratch[:size]
	} else {
		data = make([]byte, size)
	}
	if _, err := io.ReadFull(r, data); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if _, err := packetOffset(data); err != nil {
		return nil, ErrFrame
	}
	return data, nil
}

// WriteFrameBuffer fills the reserved prefix of a caller-owned buffer and
// sends a whole frame in one write when possible. The packet starts at
// frame[FramePrefixSize:]. The caller may reuse frame after this returns.
func WriteFrameBuffer(w io.Writer, frame []byte) error {
	if len(frame) < FramePrefixSize {
		return ErrFrame
	}
	wire := frame[FramePrefixSize:]
	if _, err := packetOffset(wire); err != nil {
		return ErrFrame
	}
	binary.BigEndian.PutUint16(frame, uint16(len(wire)))
	return writeExact(w, frame)
}

// WriteFrame accepts a bare packet with no writable prefix.
func WriteFrame(w io.Writer, wire []byte) error {
	if _, err := packetOffset(wire); err != nil {
		return ErrFrame
	}
	var header [FramePrefixSize]byte
	binary.BigEndian.PutUint16(header[:], uint16(len(wire)))
	if err := writeExact(w, header[:]); err != nil {
		return err
	}
	return writeExact(w, wire)
}

func writeExact(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
