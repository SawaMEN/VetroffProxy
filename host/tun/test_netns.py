#!/usr/bin/env python3
"""Real Linux TUN integration, with no external network or credentials."""
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

UID = "12345"
TABLE = "18221"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, timeout=20, **kwargs)


def ns(name, *args, **kwargs):
    return run("ip", "netns", "exec", name, *args, **kwargs)


def app(name, code, *args):
    return ns(name, "setpriv", "--reuid", UID, "--regid", UID,
              "--clear-groups", sys.executable, "-c", code, *args)


def wait_until(predicate, processes, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        for proc in processes:
            if proc.poll() is not None:
                raise RuntimeError(f"fixture exited: {proc.returncode}")
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError("fixture did not become ready")


def stop(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    return proc.returncode


ECHO = """
import socket, sys
for family, address in [(socket.AF_INET, '198.18.0.2'),
                        (socket.AF_INET6, 'fd00:1822:1::2')]:
    print("TCP", address, flush=True)
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(8)
        s.connect((address, 18080))
        payload = b'vetroff-native-tun-tcp' * 128
        s.sendall(payload)
        received = bytearray()
        while len(received) < len(payload):
            data = s.recv(4096)
            assert data, 'unexpected TCP EOF'
            received.extend(data)
        assert received == payload, 'TCP payload mismatch'
    print("UDP", address, flush=True)
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        s.connect((address, 18080))
        for payload in [b'vetroff-native-tun-udp', b'', b'follow-up']:
            s.send(payload)
            assert s.recv(65535) == payload, 'UDP payload mismatch'
print('TCP and UDP echo, IPv4 and IPv6, including empty UDP: OK')
"""

DIRECT = """
import socket, sys
try:
    with socket.create_connection(('192.0.2.1', 18443), timeout=1.5):
        allowed = True
except OSError:
    allowed = False
assert allowed == (sys.argv[1] == 'allow'), ('unexpected direct path', allowed)
"""


def main():
    if os.geteuid() != 0:
        raise SystemExit("requires root in disposable Linux CI environment")
    binary, fixture = (str(Path(p).resolve()) for p in sys.argv[1:3])
    suffix = secrets.token_hex(4)
    wan, client = "vtw-" + suffix, "vtc-" + suffix
    veth_w, veth_c = "vw" + suffix, "vc" + suffix
    namespaces, processes = [], []
    with tempfile.TemporaryDirectory(prefix="vetroff-tun-lab-") as directory:
        root = Path(directory)
        try:
            for name in (wan, client):
                run("ip", "netns", "add", name)
                namespaces.append(name)
                ns(name, "ip", "link", "set", "lo", "up")
            run("ip", "link", "add", veth_w, "netns", wan, "type", "veth",
                "peer", "name", veth_c, "netns", client)
            for name, dev, address in (
                (wan, veth_w, "192.0.2.1/24"),
                (client, veth_c, "192.0.2.2/24"),
            ):
                ns(name, "ip", "addr", "add", address, "dev", dev)
                ns(name, "ip", "link", "set", dev, "up")
            ns(wan, "ip", "addr", "add", "198.18.0.2/32", "dev", "lo")
            ns(wan, "ip", "-6", "addr", "add", "fd00:1822:1::2/128",
               "dev", "lo", "nodad")
            ns(client, "ip", "tuntap", "add", "dev", "vetroff0", "mode", "tun")
            ns(client, "ip", "addr", "add", "198.18.1.1/30", "dev", "vetroff0")
            ns(client, "ip", "-6", "addr", "add", "fd00:1822:2::1/64",
               "dev", "vetroff0", "nodad")
            ns(client, "ip", "link", "set", "vetroff0", "mtu", "1500", "up")
            # Replies injected by TUN have a source only present in the UID
            # policy table. Reverse-path checks on inbound packets have no
            # application socket UID. Disable RPF only in this throwaway lab.
            for iface in ("all", "vetroff0"):
                ns(client, "sysctl", "-w", f"net.ipv4.conf.{iface}.rp_filter=0")

            server = subprocess.Popen(
                ["ip", "netns", "exec", wan, "env",
                 "VETROFF_TUN_LAB_DIR=" + directory, fixture,
                 "-test.run", "TestTUNLabServer", "-test.v", "-test.timeout", "120s"])
            processes.append(server)
            wait_until(lambda: (root / "ready").exists(), processes)
            app(client, DIRECT, "allow")
            tunnel = subprocess.Popen(
                ["ip", "netns", "exec", client, binary,
                 "--device", "vetroff0", "--link-file", str(root / "link"),
                 "--ca-cert", str(root / "ca.pem"), "--route-uid", UID,
                 "--route", "198.18.0.2/32", "--route", "fd00:1822:1::2/128",
                 "--kill-switch"])
            processes.append(tunnel)

            def routes_ready():
                for family in ("-4", "-6"):
                    out = ns(client, "ip", family, "-N", "rule", "show",
                             capture_output=True).stdout
                    if TABLE + ":" not in out:
                        return False
                return True

            wait_until(routes_ready, processes)
            app(client, DIRECT, "deny")
            for family, address in (("-4", "198.18.0.2"),
                                    ("-6", "fd00:1822:1::2")):
                route = ns(client, "ip", family, "route", "get", address,
                           "uid", UID, capture_output=True).stdout
                print(route, flush=True)
                assert "dev vetroff0" in route, "traffic is not routed to TUN"
            try:
                app(client, ECHO)
            except subprocess.CalledProcessError:
                # Print counters before stopping the adapter or deleting namespaces.
                for args in (("ip", "-s", "link", "show", "vetroff0"),
                             ("ip", "-4", "rule", "show"),
                             ("ip", "-6", "rule", "show"),
                             ("nft", "list", "table", "inet", "vetroff_guard_" + UID),
                             ("nstat", "-az")):
                    subprocess.run(["ip", "netns", "exec", client, *args],
                                   timeout=5, check=False)
                raise
            if stop(tunnel) != 0:
                raise RuntimeError("TUN did not shut down cleanly")
            for family in ("-4", "-6"):
                out = ns(client, "ip", family, "-N", "rule", "show",
                         capture_output=True).stdout
                assert TABLE + ":" not in out, "policy rule leaked"
            out = ns(client, "nft", "list", "tables", capture_output=True).stdout
            assert "vetroff_guard_" + UID not in out, "kill switch leaked"
            app(client, DIRECT, "allow")
            print("Kill switch and route rollback: OK")
        finally:
            for proc in reversed(processes):
                stop(proc)
            for name in reversed(namespaces):
                subprocess.run(["ip", "netns", "del", name], timeout=10,
                               check=False)


if __name__ == "__main__":
    main()
