package wintunhost

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
)

func dnsScripts(index int, dns routing.SystemDNS) (check, set, reset string) {
	check = fmt.Sprintf("foreach ($ip in @('%s','%s')) { $r = @(Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' }); if ($r.Count -ne 1 -or $r[0].InterfaceIndex -ne %d) { throw 'resolver route does not use TUN' } }", dns.V4, dns.V6, index)
	set = fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @('%s','%s')", index, dns.V4, dns.V6)
	reset = fmt.Sprintf("Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses", index)
	return
}

func configureDNS(ctx context.Context, index int, dns routing.SystemDNS, run scriptRunner) (func() error, error) {
	if !dns.Enabled() || index <= 0 {
		return nil, errors.New("invalid TUN DNS configuration")
	}
	check, set, reset := dnsScripts(index, dns)
	if err := run(ctx, check); err != nil {
		return nil, err
	}
	var once sync.Once
	var cleanupErr error
	cleanup := func() error {
		once.Do(func() {
			c, cancel := routing.CleanupContext()
			defer cancel()
			cleanupErr = run(c, reset)
		})
		return cleanupErr
	}
	// The adapter is fresh and owned by this session. Reset even if the
	// mutating command fails or is interrupted after applying its changes.
	if err := run(ctx, set); err != nil {
		return nil, errors.Join(err, cleanup())
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, cleanup())
	}
	return cleanup, nil
}

func (d *Device) ConfigureDNS(ctx context.Context, name string, dns routing.SystemDNS) (func() error, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return configureDNS(ctx, iface.Index, dns, powershell)
}
