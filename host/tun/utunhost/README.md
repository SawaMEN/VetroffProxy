# Experimental macOS native TUN

The native macOS host creates a kernel utun control socket and passes raw
IPv4/IPv6 packets to the shared gVisor engine. No SOCKS listener, third-party
driver or external proxy process is used. This is a privileged standalone
CLI, not a signed Network Extension or a macOS application.

Build from host/tun using the repository Go toolchain:
```sh
GOARCH=arm64 go build -mod=readonly -o vetroff-tun-arm64 .
GOARCH=amd64 go build -mod=readonly -o vetroff-tun-amd64 .
```

Keep the connection profile owner-only. Start the matching executable:
```sh
sudo ./vetroff-tun-arm64 --device utun --link-file /path/to/connection.txt
```

The program prints the allocated interface name. Configure its addresses
and matching MTU separately, and start with only a narrow test route.
Do not install broad/default routes before independently protecting outer
transport and bootstrap DNS from recapture. The host does not change
system routes, interface MTU, DNS, firewall or kill switch. Manually added
configuration is the operator's responsibility. The process closes its own
utun socket on Ctrl+C or SIGTERM, after packet workers stop.

Optional --dns4 and --dns6 rewrite captured TCP/UDP port 53 traffic; they do
not configure the system resolver. UDP requires server support. Unit tests
cover frame encoding/decoding, interface names and cancellation. A
privileged opt-in smoke test opens a fresh interface without adding routes.
Actual end-to-end forwarding and leak prevention still require testing.

For GUI integration, use an appropriately entitled and signed
NEPacketTunnelProvider with the packet flow API rather than launching this
root CLI from the application. This CLI does not implement that extension.

## Opt-in managed split routes (new experimental mode)

Repeat --route with explicitly selected CIDRs, e.g. --route 192.0.2.222/32.
The host configures its fresh interface's address and MTU, adds selected
routes, and removes successful additions on normal exit or setup failure.
Only numeric HTTPS primary/fallback IPs outside every selected prefix are
accepted; Bond profiles and broad/default routes are refused. Configure a
valid TLS identity for the numeric endpoint. The original manual mode is
unchanged when no --route flags are supplied. Existing exact routes are
not intentionally replaced. The utun socket owns interface configuration.
This is split routing, not per-app routing or a device-wide VPN. System DNS,
firewall/kill switch, socket binding, roaming and domain-based upstreams
remain unsupported. Traffic outside the chosen prefixes is not protected.
Crash or external route edits may require manual recovery; avoid concurrent
network changes during setup. Test narrow prefixes first on a disposable host.

### Bound outer TCP carrier (experimental)

Use --outbound-interface with the name of an existing up physical interface
(e.g. Wi-Fi or Ethernet on Windows, en0 on macOS) and a profile explicitly
using Go TLS with h2-connect or h2-post. Primary and fallback HTTPS origins
are resolved once before route installation; only their pinned addresses and
ports may be dialed, using OS interface-bound TCP sockets. TLS authority,
certificate validation and HTTP origin remain unchanged. No unbound fallback
is allowed. Restart on network or upstream DNS changes. Unsupported carriers
(including NSS, QUIC, XHTTP, WSS, Necko and Bond) fail closed in this mode.
The old numeric-only split route mode remains available without the flag.
System DNS and kill switch remain disabled pending integration verification;
a successful compile is not proof of traffic isolation.

### Experimental default-route capture

Use --default-routes together with --outbound-interface, without any --route
flags, and a UDP-capable Go HTTP/2 profile. This adds two half-default routes
per IP family, leaving the original default gateways intact. More-specific
routes, including local network and any pre-existing host routes, can bypass
the tunnel. It is not a leak-proof full-device VPN. Captured port 53 traffic
can be redirected via --dns4/--dns6, but system DNS configuration is not
changed. The flag is off by default. Existing conflicting routes are not
intentionally replaced. Normal exit rolls back installed routes; a crash or
external route changes may require recovery. Do not use this mode as a kill
switch. Real-device routing and bound-carrier tests remain necessary before
using this mode beyond a disposable test host.

### Opt-in system DNS

Use --system-dns only with --default-routes and both public numeric resolver
addresses (--dns4 and --dns6). macOS additionally requires --dns-service with the exact networksetup service name mapped to --outbound-interface. It snapshots manual DNS or automatic mode, then restores it on normal exit provided the setting has not changed externally. This changes persistent service configuration; abrupt termination may require manual restoration.
Both resolver routes must point to the TUN before DNS configuration is
applied. Failed setup rolls back the routes and attempts DNS restoration.
Other interfaces, scoped resolvers, application DoH/DoT and specific routes
may still bypass the tunnel. This is not a DNS leak guarantee or kill switch.

### Experimental egress guard (not a production kill switch)

The flag --experimental-egress-guard requires --default-routes, --system-dns
and a bound Go HTTP/2 carrier. PF must already be enabled and the administrator must configure an empty dedicated final anchor named vetroff-tun in the root ruleset. This program never rewrites the global ruleset or enables/disables PF. Its anchor permits TUN, loopback and root TCP traffic to the exact pinned endpoints on the physical interface, and blocks other outbound flows. Other root processes may share the endpoint exception. Existing states, earlier quick rules and skipped interfaces may bypass the anchor. A crash may leave this anchor active; an administrator can clear only its rules with sudo pfctl -a vetroff-tun -F rules.
Existing flows, route changes, DHCP/NDP, other VPN/firewall components and
crash behavior are not guaranteed. The guard can interrupt connectivity and
must only be tested on a disposable machine with local console access. It
does not flush other firewall rules or connection states. It is not yet a
complete leak-prevention or persistent fail-closed kill switch.

The privileged CI smoke test validates the generated rules with the native PF parser in no-change mode. It does not activate the guard or verify live VPN traffic.
