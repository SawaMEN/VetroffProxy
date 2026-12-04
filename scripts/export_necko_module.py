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
    return shared.rstrip() + "\n\nexport { startNativeRuntime };\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    source = (ROOT / "experiments/firefox-necko/client.js").read_text(encoding="utf-8")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(export_module(source), encoding="utf-8")


if __name__ == "__main__":
    main()
