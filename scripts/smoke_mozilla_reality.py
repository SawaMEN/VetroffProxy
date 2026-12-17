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
           "--listen", "127.0.0.1:0", "--reality-config", identity, *args]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env) as proc:
        try:
            if not select.select([proc.stdout], [], [], 10)[0]:
                raise TimeoutError(role + " failed to start")
            ready = json.loads(proc.stdout.readline(4096))
            if ready["type"] != "ready" or ready["role"] != role:
                raise RuntimeError("unexpected startup event")
            yield int(ready["tcp_listen"].removeprefix("127.0.0.1:"))
        finally:
            proc.stdin.close()
            try:
                code = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if code:
                raise RuntimeError(role + " exited with " + str(code))


def exchange(port, listener):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as client:
        client.sendall(b"\x05\x01\x00")
        if client.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
            raise ValueError("SOCKS negotiation failed")
        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" +
                       listener.getsockname()[1].to_bytes(2, "big"))
        reply = client.recv(10, socket.MSG_WAITALL)
        if len(reply) != 10 or reply[:2] != b"\x05\x00":
            raise ValueError("SOCKS connection failed")
        with listener.accept()[0] as peer:
            peer.settimeout(10)
            for source, target in ((client, peer), (peer, client)):
                data = secrets.token_bytes(4096)
                source.sendall(data)
                if target.recv(len(data), socket.MSG_WAITALL) != data:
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
        with process(binary, env, "server", d / "server.json", "--allow-private") as server:
            for mode in ("h2-connect", "h2-post", "xhttp-stream-one",
                         "xhttp-stream-up", "xhttp-packet-up"):
                with process(binary, env, "client", d / "client.json", "--server",
                             f"https://127.0.0.1:{server}", "--transport", mode) as port:
                    exchange(port, listener)
                print("Verified", mode)


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
