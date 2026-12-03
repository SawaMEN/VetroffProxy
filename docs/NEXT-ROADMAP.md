# Next development cycle

Seven workstreams. Existing features and historical evidence are not counted as
new implementation. A workstream is complete only after its acceptance tests pass.

| # | Workstream | Acceptance |
|---|---|---|
| 1 | Modular SDK | Explicit module contract, independently packaged Android module, host integration and installation/update/removal tests |
| 2 | Protocol compatibility | Pinned old/new peer matrix, explicit wire capability validation, no downgrade on authentication or negotiation failure |
| 3 | Android Necko | Reproducible ARM64 Android native build, verified package, VPN socket ownership, on-device connection and lifecycle tests |
| 4 | Adaptive transport | Explicit compatible candidate set; new sessions only; bounded metrics; no replay or weakening of trust; loss/latency tests |
| 5 | Traffic behavior evaluation | Reproducible controlled network measurements, overhead and latency comparisons, no unsupported equivalence claims |
| 6 | TCP and UDP | Throughput, queue bounds, half-close, loss, association lifecycle and backpressure regression tests |
| 7 | CPU and memory | Paired allocation, CPU, RSS and mobile energy measurements; no regressions in correctness |

## First increment: Android module compatibility

The standalone Android binding exports ModuleInfoJSON, CheckCompatibility and
NewCompatibleSession. Module schema 1 is separate from SDK schema 1 and
vetroff-draft-0. The host must authenticate the release artifact before loading
the native library; metadata only checks local compatibility after loading.
Old NewSession remains available. No server wire format has changed.

The Android AAR still uses the Go backend. No Android Necko support is claimed.
AARs are build-time dependencies; independent runtime installation requires a
host architecture and Android packaging/loading design, tested on devices.
Do not load two incompatible Go or NSS runtimes in one host process.

## Required verification

Run the existing Go race tests, Android AAR workflow, external SDK integration,
and old/new wire tests before promoting an increment to main. Native Android
support requires real device/emulator testing, not only ELF inspection.
