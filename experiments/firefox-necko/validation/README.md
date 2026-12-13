# Validation evidence corpus

This directory stores versioned validation results, measurements and generated evidence for the experimental Necko backend. It is intentionally isolated as a data-only nested Go module. Go SDK module archives exclude nested modules, so consumers of the protocol SDK do not download this evidence corpus. The files remain tracked in this repository and are still available to the Necko experiments and release review.

Do not place protocol implementation or runtime dependencies here; keep those in the root module or the experimental Necko source directory.
