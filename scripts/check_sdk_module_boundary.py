#!/usr/bin/env python3
"""Guard nested data-only modules that keep non-SDK assets out of Go module downloads."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MODULE = 'github.com/SawaMEN/VetroffProxy'
DATA_MODULES = {
    'android/necko-host': MODULE + '/android/necko-host',
    'docs': MODULE + '/docs',
    'scripts': MODULE + '/scripts',
    'experiments/necko-bootstrap': MODULE + '/experiments/necko-bootstrap',
    'experiments/firefox-necko/validation': MODULE + '/experiments/firefox-necko/validation',
}
ALL_NESTED = tuple(DATA_MODULES) + ('host/tun', 'integration/external', 'integration/reality')
MAX_SDK_BYTES = 3 * 1024 * 1024


def main():
    for directory, expected in DATA_MODULES.items():
        path = ROOT / directory / 'go.mod'
        if not path.is_file() or path.read_text().splitlines()[0] != 'module ' + expected:
            raise SystemExit('missing or incorrect SDK data-module boundary: ' + directory)
        if any((ROOT / directory).rglob('*.go')):
            raise SystemExit('data-only module unexpectedly contains Go source: ' + directory)
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    payload = excluded = 0
    for name in filter(None, tracked):
        path = Path(name)
        if any(part.startswith(('.', '_')) or part == 'vendor' for part in path.parts):
            continue
        if any(name == prefix or name.startswith(prefix + '/') for prefix in ALL_NESTED):
            excluded += (ROOT / path).stat().st_size
        else:
            payload += (ROOT / path).stat().st_size
    if payload > MAX_SDK_BYTES:
        raise SystemExit(f'Go SDK module payload grew beyond {MAX_SDK_BYTES} bytes: {payload}')
    print(f'Go SDK module source payload: {payload:,} bytes; isolated tooling/evidence: {excluded:,} bytes')


if __name__ == '__main__':
    main()
