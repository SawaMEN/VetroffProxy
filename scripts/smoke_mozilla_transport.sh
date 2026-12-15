#!/usr/bin/env bash
# Run only against a freshly built, trusted local binary. No external traffic.
set -euo pipefail
umask 077
[[ $# == 2 && -x "$1" && ! -e "$2" ]]
binary="$(realpath "$1")"
report="$(realpath -m "$2")"
scripts="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
work="$(mktemp -d)"
echo_pid=""
server_pid=""
cleanup() {
  for pid in "$server_pid" "$echo_pid"; do
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
  rm -rf "$work"
}
trap cleanup EXIT
unset LD_LIBRARY_PATH LD_PRELOAD LD_AUDIT
# Select distinct ephemeral ports on loopback; a collision fails the smoke test.
read -r server_port echo_port h2_port h3_port < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(4)]
for s in sockets:
    s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in sockets))
for s in sockets:
    s.close()
PY
)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
  -keyout "$work/key.pem" -out "$work/cert.pem" >/dev/null 2>&1
export VETROFF_USER=local-qualification
export VETROFF_PASSWORD
VETROFF_PASSWORD="$(openssl rand -hex 32)"
python3 "$scripts/echo_server.py" --host 127.0.0.1 --port "$echo_port" > "$work/echo.log" 2>&1 &
echo_pid=$!
"$binary" server --listen "127.0.0.1:$server_port" \
  --h3-listen "127.0.0.1:$server_port" --cert "$work/cert.pem" \
  --key "$work/key.pem" --allow-private > "$work/server.log" 2>&1 &
server_pid=$!
python3 - "$server_port" "$echo_port" <<'PY'
import socket, sys, time
for port in map(int, sys.argv[1:]):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), .2):
                break
        except OSError:
            time.sleep(.1)
    else:
        raise SystemExit("loopback listener was not ready")
PY
kill -0 "$server_pid" "$echo_pid"
python3 "$scripts/field_h2_h3.py" --binary "$binary" \
  --server "https://127.0.0.1:$server_port" --sni localhost \
  --ca-cert "$work/cert.pem" --target "127.0.0.1:$echo_port" \
  --h2-port "$h2_port" --h3-port "$h3_port" --h3-fallback none \
  --rounds 3 --warmup 1 --parallel 2 --bytes 131072 \
  --min-success-percent 100 --timeout 15 --budget-seconds 120 --out "$report"
python3 - "$report" <<'PY'
import json, sys
with open(sys.argv[1]) as source:
    proof = json.load(source)
h2, h3 = (proof["route_evidence"][name] for name in ("h2_client", "h3_client"))
if not (proof["passed"] and h2["observed"] and h3["observed"]
        and h2["engine"] == h3["engine"] == "mozilla"
        and h2["tls_backend"] == h3["tls_backend"] == "nss"
        and h3["quic_backend"] == "neqo"
        and h3["h2_selected"] == 0):
    raise SystemExit("missing native H2/H3 implementation or route evidence")
PY
