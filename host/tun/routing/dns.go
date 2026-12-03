package routing

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// SystemDNS is deliberately opt-in and separate from captured DNS remapping.
type SystemDNS struct {
	V4 netip.Addr
	V6 netip.Addr
}

func ValidateSystemDNS(enabled, defaultRoutes bool, v4, v6 string) (SystemDNS, error) {
	if !enabled {
		return SystemDNS{}, nil
	}
	if !defaultRoutes {
		return SystemDNS{}, errors.New("--system-dns requires --default-routes")
	}
	a, e4 := netip.ParseAddr(v4)
	b, e6 := netip.ParseAddr(v6)
	if e4 != nil || e6 != nil || !a.Is4() || !b.Is6() || b.Is4In6() ||
		a.Zone() != "" || b.Zone() != "" || !a.IsGlobalUnicast() || !b.IsGlobalUnicast() ||
		a.IsPrivate() || b.IsPrivate() {
		return SystemDNS{}, errors.New("--system-dns requires public numeric --dns4 and --dns6 resolvers")
	}
	return SystemDNS{V4: a, V6: b}, nil
}

func (d SystemDNS) Enabled() bool { return d.V4.IsValid() && d.V6.IsValid() }

// ActivateDNS configures DNS only after routes have been installed. Cleanup
// restores DNS before removing routes, including on partial startup failure.
func ActivateDNS(ctx context.Context, routes, dns func(context.Context) (func() error, error)) (func() error, error) {
	var undoRoutes, undoDNS func() error
	return Apply(ctx, []Operation{
		{
			Add: func(ctx context.Context) (err error) {
				undoRoutes, err = routes(ctx)
				return err
			},
			Remove: func(context.Context) error { return undoRoutes() },
		},
		{
			Add: func(ctx context.Context) (err error) {
				undoDNS, err = dns(ctx)
				return err
			},
			Remove: func(context.Context) error { return undoDNS() },
		},
	})
}

// CleanupContext remains usable when startup or shutdown canceled the session.
func CleanupContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 20*time.Second)
}
