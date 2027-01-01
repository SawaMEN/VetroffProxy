"""Publish verified archives, or replace an explicitly identified mutable release.

Stage both uploads before touching published names. Restore the previous assets,
tag and notes if promotion fails; never delete the previous release upfront.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from release_verify import validate_version


def gh(*args):
    return subprocess.check_output(['gh', *args], text=True).strip()


def publish(version, commit, source, replace_commit, notes, directory, with_tun=False):
    validate_version(version)
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('invalid source commit')
    archives = sorted(directory.glob('*.tar.gz'))
    full_names = {f'vetroff_{version.removeprefix("v")}_linux_{arch}.tar.gz' for arch in ('amd64', 'arm64')}
    go_names = {f'vetroff_{version.removeprefix("v")}_linux_{arch}_go.tar.gz' for arch in ('amd64', 'arm64')}
    expected = set(full_names)
    if {p.name for p in archives} != expected:
        raise ValueError('exactly two native Linux archives are required')
    tun_names = set()
    allowed_previous = [full_names, full_names | go_names]
    if with_tun:
        import tun_release_assets
        tun_release_assets.verify(directory, version, commit)
        tun_names = tun_release_assets.names(version)
        expected |= tun_names
        allowed_previous.extend((full_names | tun_names, full_names | go_names | tun_names))
        archives += sorted(directory.glob('*.zip'))
    if source not in ('request', 'tag', 'replacement'):
        raise ValueError('unsupported release source')
    if source != 'replacement':
        if replace_commit:
            raise ValueError('replacement commit requires replacement mode')
        if source == 'request':
            tags = json.loads(gh('api', f'repos/{{owner}}/{{repo}}/git/matching-refs/tags/{version}'))
            if any(item['ref'] == 'refs/tags/' + version for item in tags):
                raise ValueError('release request must not reuse an existing tag')
        flags = ['--verify-tag'] if source == 'tag' else ['--target', commit]
        gh('release', 'create', version, *map(str, archives), *flags,
           '--prerelease' if '-' in version else '--latest', '--title', f'VetroffProxy {version}',
           '--notes-file', str(notes))
        return
    if not re.fullmatch(r'[0-9a-f]{40}', replace_commit) or replace_commit == commit:
        raise ValueError('replacement requires a different exact previous commit')
    repository = gh('repo', 'view', '--json', 'nameWithOwner', '--jq', '.nameWithOwner')
    prefix = f'repos/{repository}'
    release = json.loads(gh('api', f'{prefix}/releases/tags/{version}'))
    if release.get('immutable') or release['draft'] or release['tag_name'] != version:
        raise ValueError('only the requested mutable published release may be replaced')
    ref_path = f'{prefix}/git/refs/tags/{version}'

    def check_ref():
        ref = json.loads(gh('api', ref_path))
        if ref['object']['type'] != 'commit' or ref['object']['sha'] != replace_commit:
            raise ValueError('release tag changed or does not match replace_commit')

    check_ref()
    initial_assets = json.loads(gh('api', f'{prefix}/releases/{release["id"]}/assets',
                                   '-X', 'GET', '-F', 'per_page=100'))
    previous = {a['name']: a['id'] for a in initial_assets}
    if set(previous) not in allowed_previous:
        raise ValueError('unexpected published assets; refusing replacement')
    staged = {}
    backups = []
    promoted = []
    moved = False
    try:
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for archive in archives:
                path = Path(tmp) / (archive.name + '.pending.' + commit)
                shutil.copyfile(archive, path)
                paths.append(str(path))
            gh('release', 'upload', version, *paths)
        assets = json.loads(gh('api', f'{prefix}/releases/{release["id"]}/assets',
                               '-X', 'GET', '-F', 'per_page=100'))
        staged = {a['name'].split('.pending.')[0]: a['id'] for a in assets
                  if a['name'].endswith('.pending.' + commit)}
        if set(staged) != expected:
            raise ValueError('staged archive uploads are incomplete')
        check_ref()
        for name, asset_id in previous.items():
            gh('api', '--method', 'PATCH', f'{prefix}/releases/assets/{asset_id}',
               '-f', 'name=' + name + '.previous.' + replace_commit)
            backups.append(name)
        for name, asset_id in staged.items():
            gh('api', '--method', 'PATCH', f'{prefix}/releases/assets/{asset_id}', '-f', 'name=' + name)
            promoted.append(name)
        gh('api', '--method', 'PATCH', ref_path, '-f', 'sha=' + commit, '-F', 'force=true')
        moved = True
        gh('release', 'edit', version, '--target', commit, '--title', f'VetroffProxy {version}',
           '--notes-file', str(notes))
    except Exception:
        # Keep the old release usable if promotion fails. Attempt every rollback
        # step independently so one API error cannot skip restoring backups or tag.
        for name in promoted:
            try:
                gh('api', '--method', 'PATCH', f'{prefix}/releases/assets/{staged[name]}',
                   '-f', 'name=' + name + '.pending.' + commit)
            except Exception as cleanup_error:
                print(f'rollback failed to unpromote {name}: {cleanup_error}', file=sys.stderr)
        for name in backups:
            try:
                gh('api', '--method', 'PATCH', f'{prefix}/releases/assets/{previous[name]}', '-f', 'name=' + name)
            except Exception as cleanup_error:
                print(f'rollback failed to restore {name}: {cleanup_error}', file=sys.stderr)
        if moved:
            try:
                gh('api', '--method', 'PATCH', ref_path, '-f', 'sha=' + replace_commit, '-F', 'force=true')
            except Exception as cleanup_error:
                print(f'rollback failed to restore tag {version}: {cleanup_error}', file=sys.stderr)
        raise
    # Previous binaries survive until both archives, the tag and notes are promoted.
    for asset_id in previous.values():
        gh('api', '--method', 'DELETE', f'{prefix}/releases/assets/{asset_id}')
    print(f'Published {version} from {commit}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('version', 'commit', 'source', 'notes', 'input'):
        parser.add_argument('--' + field, required=True, type=Path if field in ('notes', 'input') else str)
    parser.add_argument('--replace-commit', default='')
    parser.add_argument('--with-tun', action='store_true')
    args = parser.parse_args()
    publish(args.version, args.commit, args.source, args.replace_commit, args.notes, args.input, args.with_tun)
