# Experimental Windows native TUN

Build from host/tun on Windows using the repository Go toolchain:
```powershell
go build -mod=readonly -o vetroff-tun.exe .
```

Obtain the signed, architecture-matched wintun.dll from the official
[Wintun distribution](https://www.wintun.net/). Keep it beside the EXE in a
directory writable only by trusted administrators; never download an
arbitrary DLL or run an elevated executable from an untrusted directory.
The driver DLL is not bundled or fetched automatically.

Start from an elevated terminal with a private connection file protected by
Windows ACLs:
```powershell
.\vetroff-tun.exe --device "VetrOFF TUN" --link-file C:\private\connection.txt
```

The program creates the adapter and packet session and uses the SDK directly,
without SOCKS or another proxy process. Configure interface addresses, MTU
and narrow test routes separately while it is running. It does not configure
Windows routing, DNS, interface MTU, firewall or kill switch. Do not change
default routes before implementing and verifying transport exclusion. On
Ctrl+C packet workers stop before the Wintun session and adapter are closed.
Manually created routing and DNS configuration is the operator's responsibility.

Both IPv4 and IPv6 packets are accepted by the common stack. The optional
DNS flags rewrite captured port 53 traffic; they do not manage Windows DNS.
UDP requires server support. Windows ACL ownership is not verified by this
prototype; keep the profile private. Building the executable is not proof
of driver initialization or end-to-end forwarding. Driver/device tests,
automatic routing, loop prevention and WFP leak protection remain open.

## Opt-in managed split routes (new experimental mode)

Repeat --route with explicitly selected CIDRs, e.g. --route 192.0.2.222/32.
The host configures its fresh interface's address and MTU, adds selected
routes, and removes successful additions on normal exit or setup failure.
Only numeric HTTPS primary/fallback IPs outside every selected prefix are
accepted; Bond profiles and broad/default routes are refused. Configure a
valid TLS identity for the numeric endpoint. The original manual mode is
unchanged when no --route flags are supplied. Existing exact routes are
not intentionally replaced. Use a fresh adapter name; the official Wintun DLL is still required.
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
addresses (--dns4 and --dns6). Windows configures only the fresh Wintun adapter, and resets its DNS servers before removing routes.
Both resolver routes must point to the TUN before DNS configuration is
applied. Failed setup rolls back the routes and attempts DNS restoration.
Other interfaces, scoped resolvers, application DoH/DoT and specific routes
may still bypass the tunnel. This is not a DNS leak guarantee or kill switch.

### Experimental egress guard (not a production kill switch)

The flag --experimental-egress-guard requires --default-routes, --system-dns
and a bound Go HTTP/2 carrier. A private dynamic WFP sublayer restricts outbound ALE authorization. Only the TUN interface, loopback and this executable's pinned TCP endpoints on the selected physical interface are permitted by this sublayer. Other existing firewall sublayers may still block permitted traffic. The rules disappear when the process terminates, including a crash.
Existing flows, route changes, DHCP/NDP, other VPN/firewall components and
crash behavior are not guaranteed. The guard can interrupt connectivity and
must only be tested on a disposable machine with local console access. It
does not flush other firewall rules or connection states. It is not yet a
complete leak-prevention or persistent fail-closed kill switch.

The CI smoke test registers real WFP filters restricted to documentation-only IPs, checks enumeration and dynamic cleanup. It does not activate the global guard or verify live VPN traffic.
