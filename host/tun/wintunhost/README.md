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
