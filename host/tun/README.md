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
tunneled. IPv6 addresses and system DNS settings are not managed. This is
not a leak-proof VPN.

The host rolls back its own successful additions on startup error and normal
SIGINT/SIGTERM. It does not change or remove existing routes. SIGKILL, crash,
and concurrent administrative route edits can leave stale policy rules;
inspect the dedicated table and rule priority before restarting. Avoid
running multiple route managers against the same table. Remove manually
configured interface addresses and the TUN device separately.

IPv4/IPv6 packet handling, TCP CONNECT and UDP v2 associations are implemented
but end-to-end forwarding and leak prevention are not yet verified. CI covers
compilation and unit tests; namespace/real-device tests remain necessary.
The Linux CLI is not included in regular VetroffProxy releases. The shared
packet engine also has an experimental [Android TUN AAR](androidtun/README.md).

## DNS and optional UID kill switch

`--dns4 9.9.9.9` and `--dns6 2620:fe::fe` remap captured TCP/UDP
destination port 53 to the specified numeric resolver through the Vetroff
exit. Responses retain the original virtual endpoint. Unconfigured address
families and other ports are unchanged. UDP forwarding requires server
support; TCP-only profiles cannot carry UDP DNS. No local DNS daemon or
system resolver configuration is changed. Applications must use a DNS
destination routed into TUN (not a local stub).

`--kill-switch` requires managed routes and nftables. It atomically installs
a separate inet table named `vetroff_guard_UID`, dropping locally generated
IP traffic from that UID when its output interface is not the selected TUN.
This also blocks direct loopback IP connections and destinations omitted
from split routes. The host UID remains unaffected. Use an isolated test
UID and network namespace first. The guard is installed before routes and
removed after successful route cleanup; on process crash or failed cleanup
it may remain and intentionally block the selected UID. Do not start a
second guard for the same UID. After inspecting and removing stale routes
and ensuring no other instance owns the table, recover with
`sudo nft delete table inet vetroff_guard_UID` (replace UID).

This is not a device-wide DNS leak guarantee: Unix-domain resolver APIs,
delegation to other UIDs, privileged processes, previously transferred
sockets, namespace changes and external firewall modifications are outside
its scope. On normal stop the guard is removed; it does not persist across
reboot or cover time before activation. DoH/DoT are not rewritten.
The real network behavior still requires end-to-end testing.

For Windows, see the experimental [Wintun host](wintunhost/README.md).

For macOS, see the experimental [utun host](utunhost/README.md).

## Integration verification

The Linux CI job now runs test_netns.py as root on a disposable runner.
It creates two temporary network namespaces connected only by a veth pair.
A local TLS Vetroff server and IPv4/IPv6 TCP/UDP echo services run in one;
a real TUN, policy routes and UID firewall guard run in the other.
The test checks payload integrity, zero-length UDP, denial of a direct
connection, orderly cleanup and restoration of direct connectivity.
No external VPN server, Internet traffic or production credentials are used.
Linux and Windows ARM64 builds are also checked in CI. Cross-compilation
does not establish real-device compatibility. Check the workflow results
before treating any of these tests as passed.

Linux reverse-path filtering caveat: UID policy routes select locally
originated socket traffic, but IPv4 reverse-path checks on injected
packets do not have that application's UID. Strict or loose rp_filter
can reject otherwise valid replies depending on the main routing table.
Check the effective per-interface and all-interface rp_filter values and
reverse routing in an isolated test namespace first. The host does not
modify these sysctls. The disposable CI namespace explicitly disables RPF
on its own TUN and all-interface setting, leaving the runner's primary
namespace untouched. No host-wide sysctl changes are performed.
