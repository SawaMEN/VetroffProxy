#!/usr/bin/env python3
"""List verified compact Go-core and optional native Linux assets."""
import argparse
from pathlib import Path
import tempfile

import unified_archive
import release_verify
from private_files import write_exclusive


def render(folder, version, commit, with_tun=False):
    release_verify.validate_version(version)
    full_names = (
        "vetroff_" + version[1:] + "_linux_amd64.tar.gz",
        "vetroff_" + version[1:] + "_linux_arm64.tar.gz",
    )
    go_names = (
        "vetroff_" + version[1:] + "_linux_amd64_go.tar.gz",
        "vetroff_" + version[1:] + "_linux_arm64_go.tar.gz",
    )
    expected = set(full_names + go_names)
    if {p.name for p in folder.glob("*.tar.gz")} != expected:
        raise ValueError("expected Go-only and full native archives for both Linux architectures")

    for name in full_names:
        with tempfile.TemporaryDirectory(prefix="vetroff-notes-") as tmp:
            unified_archive.unpack(folder / name, Path(tmp), version, commit)
            if (Path(tmp) / "tun-build.json").exists():
                raise ValueError("TUN host adapter must remain a separate optional asset")

    for arch in ("amd64", "arm64"):
        release_verify.verify(argparse.Namespace(
            input=str(folder), version=version, commit=commit,
            target=f"linux/{arch}/go"))

    names = list(full_names + go_names)
    if with_tun:
        import tun_release_assets
        tun_release_assets.verify(folder, version, commit)
        names += sorted(tun_release_assets.names(version))

    lines = [
        "# VetroffProxy " + version,
        "",
        "Protocol core distributions; the Go SDK remains the primary embedding interface.",
        "Go-only AMD64/ARM64: compact CGO-disabled process adapter using Go TLS/quic-go.",
        "Full AMD64/ARM64: optional NSS-enabled process adapter and verified Necko runtime.",
        "TUN host adapters are separate optional platform archives, not part of the protocol core.",
        "",
        "Source commit: " + commit,
        "",
        "| Archive | SHA-256 | Bytes |",
        "|---|---|---:|",
    ]
    for name in names:
        file = folder / name
        lines.append("| " + name + " | " + release_verify.sha(file) + " | " + str(file.stat().st_size) + " |")
    lines.extend((
        "",
        "For application embedding, import the Go SDK; these CLI archives are optional process adapters.",
        "Verify GitHub artifact attestations for this repository, source commit and release workflow.",
        "Keep the full native bundle intact, including runtime/ and lib/.",
        "The protocol/runtime remain experimental; the version number does not establish DPI indistinguishability.",
        "",
    ))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--with-tun", action="store_true")
    a = parser.parse_args()
    write_exclusive(a.out, render(a.input, a.version, a.commit, a.with_tun), 0o600)


if __name__ == "__main__":
    main()
