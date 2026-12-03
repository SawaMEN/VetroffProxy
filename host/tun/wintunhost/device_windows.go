package wintunhost

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const ringCapacity = 4 << 20

// Device is owned by one session. Close only after packet workers stop.
type Device struct {
	adapter *wintun.Adapter
	session wintun.Session
}

func validateName(name string) error {
	if len(name) < 1 || len(name) > 64 || strings.TrimSpace(name) != name {
		return errors.New("invalid Wintun adapter name")
	}
	for _, c := range name {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == ' ') {
			return errors.New("invalid Wintun adapter name")
		}
	}
	return nil
}

func Open(name string) (*Device, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	if wintun.Version() == "unknown" {
		return nil, errors.New("trusted architecture-matched wintun.dll is required")
	}
	adapter, err := wintun.CreateAdapter(name, "Wintun", nil)
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter: %w", err)
	}
	session, err := adapter.StartSession(ringCapacity)
	if err != nil {
		adapter.Close()
		return nil, fmt.Errorf("start Wintun session: %w", err)
	}
	return &Device{adapter: adapter, session: session}, nil
}

func (d *Device) Close() error {
	d.session.End()
	return d.adapter.Close()
}

// Read copies before releasing Wintun's receive ring; the copy belongs to
// the packet engine. Wait in bounded intervals to honor cancellation.
func (d *Device) ReadPacket(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		packet, err := d.session.ReceivePacket()
		if err == nil {
			data := append([]byte(nil), packet...)
			d.session.ReleaseReceivePacket(packet)
			return data, nil
		}
		if !errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return nil, err
		}
		event, err := windows.WaitForSingleObject(d.session.ReadWaitEvent(), 100)
		if err != nil {
			return nil, err
		}
		if event != windows.WAIT_OBJECT_0 && event != uint32(windows.WAIT_TIMEOUT) {
			return nil, fmt.Errorf("unexpected Wintun wait result: %d", event)
		}
	}
}

func (d *Device) WritePacket(ctx context.Context, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 || len(data) > wintun.PacketSizeMax {
		return errors.New("invalid IP packet length")
	}
	packet, err := d.session.AllocateSendPacket(len(data))
	if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		// Treat ring saturation as packet loss; TCP handles retransmission.
		return nil
	}
	if err != nil {
		return err
	}
	copy(packet, data)
	d.session.SendPacket(packet)
	return nil
}
