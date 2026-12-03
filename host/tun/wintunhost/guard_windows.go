package wintunhost

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"github.com/SawaMEN/VetroffProxy/host/tun/routing"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func interfaceLUID(name string) (uint64, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	var luid uint64
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceIndexToLuid")
	if err := proc.Find(); err != nil {
		return 0, err
	}
	code, _, _ := proc.Call(uintptr(iface.Index), uintptr(unsafe.Pointer(&luid)))
	if code != 0 {
		return 0, syscall.Errno(code)
	}
	if luid == 0 {
		return 0, errors.New("invalid interface LUID")
	}
	return luid, nil
}

func guardRules(tun, physical uint64, app string, endpoints []netip.AddrPort) []*wf.Rule {
	match := func(field wf.FieldID, value any) *wf.Match {
		return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: value}
	}
	var permits, blocks []*wf.Rule
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
		permit := func(name string, conditions ...*wf.Match) {
			permits = append(permits, &wf.Rule{Name: name, Layer: layer, Weight: 100, Action: wf.ActionPermit, Conditions: conditions})
		}
		permit("VetrOFF TUN interface", match(wf.FieldIPLocalInterface, tun))
		permit("VetrOFF local loopback", &wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
		for _, endpoint := range endpoints {
			if endpoint.Addr().Is4() != (layer == wf.LayerALEAuthConnectV4) {
				continue
			}
			permit("VetrOFF pinned TCP carrier",
				match(wf.FieldALEAppID, app),
				match(wf.FieldIPLocalInterface, physical),
				match(wf.FieldIPProtocol, wf.IPProtoTCP),
				match(wf.FieldIPRemoteAddress, endpoint.Addr()),
				match(wf.FieldIPRemotePort, endpoint.Port()))
		}
		blocks = append(blocks, &wf.Rule{Name: "VetrOFF deny other outbound authorization", Layer: layer, Weight: 1, Action: wf.ActionBlock})
	}
	return append(permits, blocks...)
}

// Guard adds only a dynamic, private WFP sublayer. Permits are soft so they
// do not deliberately override blocks in existing firewall sublayers.
// The experimental guard targets ALE outbound authorization, not packet
// layers or a persistent fail-closed policy after process termination.
func (d *Device) Guard(ctx context.Context, name, outbound string, endpoints []netip.AddrPort) (func() error, error) {
	pinned, err := routing.GuardEndpoints(endpoints)
	if err != nil {
		return nil, err
	}
	tun, err := interfaceLUID(name)
	if err != nil {
		return nil, err
	}
	physical, err := interfaceLUID(outbound)
	if err != nil || physical == tun {
		return nil, errors.New("invalid physical interface for WFP guard")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	app, err := wf.AppID(executable)
	if err != nil {
		return nil, err
	}
	session, err := wf.New(&wf.Options{Name: "VetrOFF experimental egress guard", Dynamic: true})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (func() error, error) { return nil, errors.Join(err, session.Close()) }
	guid, err := windows.GenerateGUID()
	if err != nil {
		return fail(err)
	}
	layer := wf.SublayerID(guid)
	if err := session.AddSublayer(&wf.Sublayer{ID: layer, Name: "VetrOFF private session", Weight: 0}); err != nil {
		return fail(err)
	}
	for _, rule := range guardRules(tun, physical, app, pinned) {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		id, err := windows.GenerateGUID()
		if err != nil {
			return fail(err)
		}
		rule.ID, rule.Sublayer = wf.RuleID(id), layer
		if err := session.AddRule(rule); err != nil {
			return fail(err)
		}
	}
	var once sync.Once
	var closeErr error
	return func() error {
		once.Do(func() { closeErr = session.Close() })
		return closeErr
	}, nil
}
