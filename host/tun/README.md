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

## Optional automatic routing

Without route flags, routing remains manual. With route flags, the process
adds routes to a dedicated Linux policy table, selected only for an explicitly
specified non-root application UID. The transport must run under a different
real UID (usually root for CAP_NET_ADMIN); its outgoing sockets and bootstrap
DNS are therefore not selected by these rules. This does not change the main
routing table or existing rules, and rejects occupied tables/priorities.

For example, after configuring the interface, target UID 1000 (replace with
the actual application UID), initially using a single test destination:

```sh
sudo ./vetroff-tun --device vetroff0 --link-file /path/to/connection.txt \
  --route-uid 1000 --route 192.0.2.0/24
```

For all IPv4 destinations of that UID use `--route 0.0.0.0/0`; add
`--route ::/0` only after configuring IPv6 on the interface. Do not use
these broad routes on a remote administration host without a recovery plan.
Set `--route-table` and `--route-priority` to unused values if needed.
Existing higher-priority rules can still take precedence. Traffic belonging
to other UIDs, local services, and system resolver daemons is not necessarily
tunneled. DNS settings, firewall, IPv6 addresses and kill switch are not
managed. This is not a leak-proof VPN.

The host rolls back its own successful additions on startup error and normal
SIGINT/SIGTERM. It does not change or remove existing routes. SIGKILL, crash,
and concurrent administrative route edits can leave stale policy rules;
inspect the dedicated table and rule priority before restarting. Avoid
running multiple route managers against the same table. Remove manually
configured interface addresses and the TUN device separately.

IPv4/IPv6 packet handling, TCP CONNECT and UDP v2 associations are implemented
but end-to-end forwarding and leak prevention are not yet verified. CI covers
compilation and unit tests; namespace/real-device tests remain necessary.
The host is Linux-only and is not included in regular VetroffProxy releases.
