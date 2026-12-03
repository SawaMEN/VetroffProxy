# Native Linux TUN host (experimental)

Separate optional Go module. It links the Apache-2.0 gVisor IP stack and the
public VetroffProxy Go SDK in one process. It does not import tun2socks or start
a SOCKS listener. The main module, AAR, CLI and server remain unchanged.

Build from this directory using the repository's Go toolchain:

```sh
go build -mod=readonly -o vetroff-tun .
```

Create a persistent TUN owned by the current user, configure its MTU, and run:

```sh
sudo ip tuntap add dev vetroff0 mode tun user "$(id -un)"
sudo ip addr add 198.18.0.1/30 dev vetroff0
sudo ip link set dev vetroff0 mtu 1500 up
./vetroff-tun --device vetroff0 --link-file /path/to/connection.txt
```

The connection file must be owner-only. An optional `--ca-cert` can add a
trusted CA. `--tcp-only` disables UDP; Bond profiles are TCP-only.

Start with an isolated test route. The host does not change routing, DNS,
firewall, IPv6 interface addresses, or default routes. Before adding any
broad route, ensure all outer server connections and bootstrap DNS can reach
the physical network independently of the TUN. Do not rely on this host
as a kill switch. Remove your routes and interface after shutdown.

IPv4/IPv6 packet handling, TCP CONNECT and UDP v2 associations are implemented
but end-to-end forwarding and leak prevention are not yet verified. CI covers
compilation and unit tests; namespace/real-device tests remain necessary.
The host is Linux-only and is not included in regular VetroffProxy releases.
