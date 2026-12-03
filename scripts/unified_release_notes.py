#!/usr/bin/env python3
"""List independently verified unified assets with one archive per architecture."""
import argparse
from pathlib import Path
import tempfile

import unified_archive

import release_verify
from private_files import write_exclusive


def render(folder, version, commit, with_tun=False):
    release_verify.validate_version(version)
    names = (
        "vetroff_" + version[1:] + "_linux_amd64.tar.gz",
        "vetroff_" + version[1:] + "_linux_arm64.tar.gz",
    )
    if {p.name for p in folder.glob("*.tar.gz")} != set(names):
        raise ValueError("expected exactly one Linux archive per architecture")
    for name in names:
        with tempfile.TemporaryDirectory(prefix="vetroff-notes-") as tmp:
            unified_archive.unpack(folder / name, Path(tmp), version, commit)
            if with_tun and not (Path(tmp) / 'tun-build.json').is_file():
                raise ValueError('release is missing embedded TUN')
    if with_tun:
        import tun_release_assets
        tun_release_assets.verify(folder, version, commit)
        names += tuple(sorted(tun_release_assets.names(version)))
    lines = [
        "# VetroffProxy " + version,
        "",
        "Unified Linux distribution with one download per architecture.",
        "AMD64: a single NSS-enabled CLI and the complete verified Necko runtime.",
        "ARM64: a single NSS-enabled CLI and the complete verified Necko runtime.",
        "",
        "Source commit: " + commit,
        "",
        "| Archive | SHA-256 | Bytes |",
        "|---|---|---:|",
    ]
    if with_tun:
        lines[2] = 'Unified Linux distribution: NSS, Necko and native vetroff-tun in each archive.'
        lines[3] = 'Windows, macOS and Android TUN packages are separate assets in this same release.'
        lines[4] = 'Windows requires the official Wintun DLL; platform integrations remain experimental.'
    for name in names:
        file = folder / name
        lines.append("| " + name + " | " + release_verify.sha(file) + " | " + str(file.stat().st_size) + " |")
    lines.extend(("", "Verify GitHub artifact attestations for this repository, source commit and release workflow.",
                  "Keep the full extracted bundle, including runtime/ and lib/.",
                  "The protocol/runtime remain experimental; the version number does not establish DPI indistinguishability.", ""))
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
