#!/usr/bin/env python3
"""Generate a non-autostarting privileged module from the shared Gecko runtime.

The output is a build input, not a standalone Android backend. A native host
must provide process isolation, configuration validation and socket ownership.
"""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "// VETROFF_STANDALONE_ENTRY"


def export_module(source: str) -> str:
    if source.count(MARKER) != 1:
        raise ValueError("standalone entry marker must occur exactly once")
    shared, entry = source.split(MARKER)
    if "function startNativeRuntime(" not in shared or "spinEventLoopUntil(" in shared:
        raise ValueError("shared runtime boundary changed")
    if "spinEventLoopUntil(" not in entry:
        raise ValueError("standalone entry missing")
    return shared.rstrip() + r"""

export { startNativeRuntime };

// Read-only embedding handshake. No connection configuration, native socket
// operation or script input is accepted through this event.
export const VetroffModuleInfo = Object.freeze({
  onEvent(event, data, callback) {
    if (event !== "Vetroff:ModuleInfo") {
      callback.onError("unsupported module event");
      return;
    }
    callback.onSuccess({
      schema: 1,
      module: "VetroffRuntime",
      transportSchema: 2,
      vpnTransportAvailable: false,
    });
  },
});

// Schema 1 remains the manual diagnostic. Schema 2 requires TLS 1.3 and
// carries identity inputs to the existing native verifier. Neither schema
// accepts custom trust roots, bypass settings, discovery or scripts.
function validServerName(value) {
  return typeof value === "string" && (value === "" ||
    (value.length <= 253 && !/^[0-9.]+$/.test(value) &&
      value.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))));
}

function validSPKIPin(value) {
  return typeof value === "string" && (value === "" ||
    /^sha256\/[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/.test(value));
}
function androidTransportConfig(data) {
  if (!data || typeof data !== "object" || ![1, 2].includes(data.schema) ||
      typeof data.proxyHost !== "string" || data.proxyHost.length > 253 ||
      !data.proxyHost.split(".").every(label =>
        /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label)) ||
      !Number.isInteger(data.proxyPort) || data.proxyPort < 1 || data.proxyPort > 65535 ||
      typeof data.authorization !== "string" || data.authorization.length > 1400 ||
      !/^Basic [A-Za-z0-9+/]+={0,2}$/.test(data.authorization) ||
      (data.authorization.length - 6) % 4 !== 0 ||
      typeof data.ipcToken !== "string" || !/^[0-9a-f]{32}$/.test(data.ipcToken) ||
      !["h2-connect", "h3-connect"].includes(data.transport) ||
      !Number.isInteger(data.maxConnections) ||
      data.maxConnections < 1 || data.maxConnections > 128) {
    throw new Error("invalid transport configuration");
  }
  const allowed = new Set(["schema", "proxyHost", "proxyPort", "authorization",
    "ipcToken", "transport", "maxConnections"]);
  if (data.schema === 2) {
    for (const key of ["serverName", "spkiPin", "requireTls13"]) allowed.add(key);
    if (!validServerName(data.serverName) || !validSPKIPin(data.spkiPin) ||
        data.requireTls13 !== true) throw new Error("invalid identity policy");
  }
  if (Object.keys(data).some(key => !allowed.has(key))) {
    throw new Error("unsupported transport configuration");
  }
  return {
    proxy_host: data.proxyHost, proxy_port: data.proxyPort,
    server_name: data.schema === 2 ? data.serverName : "",
    pin_sha256: data.schema === 2 ? data.spkiPin : "",
    require_tls13: data.schema === 2,
    authorization: data.authorization, socks_token: data.ipcToken,
    transport: data.transport, listen_port: 0,
    max_connections: data.maxConnections,
    max_retained_connections: data.maxConnections * 4,
    connect_timeout_ms: 15000, idle_timeout_ms: 300000,
    drain_timeout_ms: 30000, stats_interval_ms: 0, ca_pem: "",
  };
}

// A single, process-scoped start. No credentials in replies, no retry after
// native initialization failure. A listener-ready reply is not remote health.
export function makeAndroidTransportControl(startRuntime) {
  let runtime = null;
  let state = "idle";
  return Object.freeze({
    onEvent(event, data, callback) {
      if (event === "Vetroff:TransportStop") {
        try {
          if (runtime) {
            runtime.stop();
            runtime = null;
          }
          if (state !== "idle" && state !== "failed") state = "stopped";
          callback.onSuccess({schema: 1, state});
        } catch {
          state = "failed";
          callback.onError("transport-stop-failed");
        }
        return;
      }
      if (event !== "Vetroff:TransportStart") {
        callback.onError("unsupported transport event");
        return;
      }
      if (state !== "idle") {
        callback.onError("transport-already-claimed");
        return;
      }
      let config;
      try {
        config = androidTransportConfig(data);
      } catch {
        callback.onError("invalid-transport-configuration");
        return;
      }
      state = "starting";
      try {
        let port = 0;
        runtime = startRuntime(config, report => {
          if (report.type !== "ready") return;
          const match = /^127[.]0[.]0[.]1:([0-9]{1,5})$/.exec(report.listen);
          if (!match || Number(match[1]) < 1 || Number(match[1]) > 65535 || port) {
            throw new Error("invalid native listener");
          }
          port = Number(match[1]);
        }, "android-necko");
        if (!port || runtime.isStopped()) throw new Error("native listener unavailable");
        state = "listener-ready";
        const reply = {schema: data.schema, state, port, vpnTransportAvailable: false};
        // Acknowledges configuration, not successful TLS or remote traffic.
        if (data.schema === 2) reply.identityPolicyConfigured = true;
        callback.onSuccess(reply);
      } catch {
        try { runtime?.stop(); } catch {}
        runtime = null;
        state = "failed";
        callback.onError("transport-start-failed");
      }
    },
  });
}

export const VetroffTransportControl = makeAndroidTransportControl(startNativeRuntime);
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    source = (ROOT / "experiments/firefox-necko/client.js").read_text(encoding="utf-8")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(export_module(source), encoding="utf-8")


if __name__ == "__main__":
    main()
