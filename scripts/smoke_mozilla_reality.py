#!/usr/bin/env python3
"""Exercise the unpacked NSS REALITY CLI exclusively on loopback."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile


@contextlib.contextmanager
def process(binary, env, role, identity, *args):
    cmd = [binary, role, "--events-json", "--shutdown-on-stdin-eof",
           "--listen", "127.0.0.1:0", *args]
    if identity is not None:
        cmd.extend(["--reality-config", identity])
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
        try:
            if not select.select([proc.stdout], [], [], 10)[0]:
                raise TimeoutError(role + " failed to start")
            ready = json.loads(proc.stdout.readline(4096))
            if ready["type"] != "ready" or ready["role"] != role:
                raise RuntimeError("unexpected startup event")
            yield ready
        finally:
            proc.stdin.close()
            try:
                code = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if code:
                raise RuntimeError(role + " exited with " + str(code))


def receive_exact(sock, size):
    # A timeout makes Python sockets nonblocking underneath. Even MSG_WAITALL
    # can return just the first QUIC-sized chunk on the local SOCKS stream.
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("unexpected end of SOCKS stream")
        data.extend(chunk)
    return bytes(data)


def exchange(port, listener):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
        client.sendall(b"\x05\x01\x00")
        if receive_exact(client, 2) != b"\x05\x00":
            raise ValueError("SOCKS negotiation failed")
        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" +
                       listener.getsockname()[1].to_bytes(2, "big"))
        reply = receive_exact(client, 10)
        if len(reply) != 10 or reply[:2] != b"\x05\x00":
            raise ValueError("SOCKS connection failed")
        with listener.accept()[0] as peer:
            peer.settimeout(10)
            for source, target in ((client, peer), (peer, client)):
                data = secrets.token_bytes(4096)
                source.sendall(data)
                if receive_exact(target, len(data)) != data:
                    raise ValueError("payload mismatch")


def main(binary):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("VETROFF_", "LD_"))}
    env.update(VETROFF_USER="local", VETROFF_PASSWORD=secrets.token_hex(24))
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        d = Path(tmp) / "identity"
        subprocess.run([binary, "reality-keygen", "--out", d,
                        "--server-name", "test.example"], env=env, check=True, timeout=10)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(10)
        with process(binary, env, "server", d / "server.json", "--allow-private",
                     "--h3-listen", "127.0.0.1:0") as server:
            for mode in ("h2-connect", "h2-post", "xhttp-stream-one",
                         "xhttp-stream-up", "xhttp-packet-up", "h3-connect", "h3-post"):
                address = server["udp_listen" if mode.startswith("h3-") else "tcp_listen"]
                for extra in ([], ["--browser-profile", "firefox-162"]):
                    with process(binary, env, "client", d / "client.json", "--server",
                                 f"https://{address}", "--transport", mode, *extra) as client:
                        exchange(int(client["tcp_listen"].removeprefix("127.0.0.1:")), listener)
                    print("Verified", mode, *extra)
                link, qr = d / (mode + ".link"), d / (mode + ".png")
                cmd = [binary, "share", "--server", f"https://{address}", "--transport", mode,
                       "--browser-profile", "firefox-162", "--reality-config", d / "client.json",
                       "--out", link, "--qr-out", qr]
                result = subprocess.run(cmd, env=env, capture_output=True, check=True, timeout=10)
                if b"vetroff://" in result.stdout + result.stderr or not qr.read_bytes().startswith(b"\x89PNG"):
                    raise ValueError("unexpected share output")
                if any(f.stat().st_mode & 0o077 for f in (link, qr)):
                    raise ValueError("permissive file permissions")
                checked = subprocess.check_output([binary, "check-config", "--link-file", link, "--json"],
                                                  env=env, timeout=10)
                info = json.loads(checked)["settings"]
                if (info["security"] != "reality" or info["browser_profile"] != "firefox-162" or
                        env["VETROFF_PASSWORD"].encode() in checked or b"test.example" in checked):
                    raise ValueError("unexpected validation output")
                with process(binary, env, "client", None, "--link-file", link) as client:
                    exchange(int(client["tcp_listen"].removeprefix("127.0.0.1:")), listener)
                print("Verified", mode, "v2 link + QR")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
