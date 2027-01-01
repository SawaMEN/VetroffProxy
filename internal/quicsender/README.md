# QUIC sender algorithms

The bbr, brutal and common packages are adapted from [apernet/hysteria](https://github.com/apernet/hysteria/tree/8dcf134363dfbb333ad7c312a745d463aa8f5218/core/internal/congestion) at commit 8dcf134363dfbb333ad7c312a745d463aa8f5218. The MIT notice is included in the repository LICENSE, also distributed with binaries. We use local package paths, Go standard type constraints and the same pinned apernet/quic-go revision as that source. The sender hooks only run on HTTP/3 connections and are excluded from Mozilla-only builds. Neqo has independent Rust controllers.
