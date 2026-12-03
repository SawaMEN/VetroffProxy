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
