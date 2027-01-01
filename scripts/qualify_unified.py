#!/usr/bin/env python3
"""Qualify actual unified archives and reversible native installation on CI."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

import deploy_cli
import merge_necko_nss as merge
import necko_bundle
from necko_platform import host_platform
import release_verify as contract
import unified_archive

ROOT = Path(__file__).resolve().parents[1]


def check_sender_profiles(executable):
    """Check selection on the installed NSS + Necko bundle without dialing."""
    with tempfile.TemporaryDirectory(prefix='vetroff-senders-') as tmp:
        folder = Path(tmp) / 'fixture'
        subprocess.run([executable, 'setup', '--out', folder, '--auto-cert',
                        '--server', 'https://127.0.0.1:443', '--transport', 'h3-connect',
                        '--quic-congestion', 'brutal-fixed:20'],
                       stdout=subprocess.DEVNULL, check=True, timeout=30)
        check = [executable, 'check-config', '--json']
        server = json.loads(subprocess.check_output(
            [*check, '--config', folder / 'server.json'], timeout=30))
        if not server.get('ok') or server['settings']['quic_congestion'] != 'brutal-fixed:20':
            raise ValueError('server sender profile not retained')
        client = [*check, '--link-file', folder / 'connection.txt', '--ca-cert', folder / 'cert.pem']
        for name, backend in (('', 'necko'), ('bbr', 'quic-go'), ('brutal:20', 'quic-go')):
            flags = ['--quic-congestion', name] if name else []
            report = json.loads(subprocess.check_output([*client, *flags], timeout=60))
            settings = report.get('settings', {})
            if (not report.get('ok') or settings.get('quic_backend') != backend
                    or settings.get('quic_congestion') != name):
                raise ValueError('unexpected HTTP/3 sender on installed archive')
        invalid = subprocess.run([*client, '--quic-congestion', 'brutal:0'],
                                 capture_output=True, timeout=30)
        if (invalid.returncode == 0 or not any(c.get('reason') == 'invalid_brutal_rate'
                for c in json.loads(invalid.stdout)['checks'] if not c['ok'])):
            raise ValueError('missing invalid Brutal rate diagnostic')


def qualify(a):
    if host_platform() != 'linux-' + a.arch:
        raise ValueError('unified native qualification requires its own architecture')
    # Verify the NSS archive independently, before executing its CLI.
    contract.verify(argparse.Namespace(input=str(a.nss.parent), version=a.version,
                                      commit=a.commit, target='linux/'+a.arch+'/nss'))
    with tempfile.TemporaryDirectory(prefix='vetroff-unified-check-') as tmp:
        root = Path(tmp)
        unpacked = root / 'bundle'
        unpacked.mkdir()
        nss = unified_archive.unpack(a.archive, unpacked, a.version, a.commit)
        manifest = necko_bundle.verify(unpacked, 'linux-'+a.arch,
                                      ROOT/'experiments/firefox-necko/gecko.lock.json',
                                      ROOT/'experiments/firefox-necko/client.js')
        replica = root / 'repeat.tar.gz'
        if merge.make_archive(unpacked, replica) != merge.sha(a.archive):
            raise ValueError('unified archive is not reproducible from verified contents')
    manager = deploy_cli.Deployment(a.install)
    before = manager.install(a.nss, deploy_cli.digest(a.nss), a.version, a.commit, archive=True)
    record = manager.install(a.archive, deploy_cli.digest(a.archive), a.version, a.commit, archive=True)
    if manager.rollback()['identity'] != before['identity']:
        raise ValueError('unified rollback did not restore NSS-only installation')
    again = manager.install(a.archive, deploy_cli.digest(a.archive), a.version, a.commit, archive=True)
    if again != record:
        raise ValueError('immutable unified reinstall changed its installation record')
    executable, installed = manager.bundle(record['identity'])
    bundle = executable.parent
    info = json.loads(subprocess.check_output([str(executable), 'version', '--json'], timeout=15))
    if (info.get('version') != a.version or info.get('commit') != a.commit or
            info.get('goarch') != a.arch or info.get('dirty') is not False or
            info.get('build_flavor') != 'nss' or
            info.get('nss_version') != nss['runtime']['mozilla']['nss_version'] or
            not {'necko', 'mozilla', 'builtin'} <= set(info.get('transport_engines', []))):
        raise ValueError('actual combined binary differs from source/version/backends')
    subprocess.run([str(bundle/'vetroff-necko'), '--bundle', str(bundle), '--verify'],
                   timeout=60, check=True)
    check_sender_profiles(executable)
    result = dict(schema=1, status='verified-before-transfer-gates', platform='linux-'+a.arch,
                  version=a.version, commit=a.commit, archive=a.archive.name,
                  archive_sha256=merge.sha(a.archive), archive_bytes=a.archive.stat().st_size,
                  manifest_files=len(manifest['files']), source_lock_sha256=manifest['source_lock_sha256'],
                  client_js_sha256=manifest['client_js_sha256'], installed_bundle=str(bundle),
                  checks=['offline-full-manifest', 'all-ELF-architectures', 'NSS-input-contract',
                          'exact-Necko-source-and-helper', 'deterministic-archive', 'native-build-identity',
                          'NSS-install', 'unified-install', 'rollback', 'immutable-reinstall',
                          'native-helper-verification', 'installed-sender-profiles'], binary=info,
                  scope='Actual archived and installed files; transfer gates run next on this installed bundle.')
    with a.report.open('x') as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write('\n')
    return result


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('archive','nss','install','report'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--version',required=True)
    p.add_argument('--commit',required=True)
    p.add_argument('--arch',choices=('amd64','arm64'),required=True)
    a=p.parse_args()
    result=qualify(a)
    print('Verified native unified archive:',result['archive'],result['archive_sha256'])
