import io
import copy
import json
from pathlib import Path
import tempfile
import unittest
import tomllib
import hashlib
import shutil
import subprocess
from unittest import mock

import build_neqo


class NeqoBuildIntegrity(unittest.TestCase):
    def test_source_patch_is_pinned_repeatable_and_rejects_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'checkout'
            target = source / 'neqo-http3/src/connection.rs'
            target.parent.mkdir(parents=True)
            target.write_text('old\n')
            subprocess.run(['git', 'init', '-q', source], check=True)
            subprocess.run(['git', '-C', source, 'add', '.'], check=True)
            subprocess.run(['git', '-C', source, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'fixture'], check=True)
            revision = subprocess.check_output(['git', '-C', source, 'rev-parse', 'HEAD'], text=True).strip()
            patch_file = root / 'fix.patch'
            patch_file.write_text('--- a/neqo-http3/src/connection.rs\n+++ b/neqo-http3/src/connection.rs\n@@ -1 +1 @@\n-old\n+new\n')
            digest = lambda b: hashlib.sha256(b).hexdigest()
            patch = dict(path='fix.patch', sha256=digest(patch_file.read_bytes()), source_path='neqo-http3/src/connection.rs', before_sha256=digest(b'old\n'), after_sha256=digest(b'new\n'))
            with mock.patch.object(build_neqo, 'ROOT', root):
                build_neqo.apply_source_patch(source, patch, revision)
                build_neqo.apply_source_patch(source, patch, revision)
                self.assertEqual(target.read_bytes(), b'new\n')
                with self.assertRaisesRegex(ValueError, 'revision'):
                    build_neqo.apply_source_patch(source, patch, '0' * 40)
                target.write_text('unreviewed\n')
                with self.assertRaises(ValueError):
                    build_neqo.apply_source_patch(source, patch, revision)

    def test_server_patch_covers_both_implementations(self):
        for lock, name in (('neqo', 'neqo-classic-connect-half-close'),
                           ('standalone-native', 'neqo-0.37.0-classic-connect-half-close')):
            with self.subTest(lock=lock):
                pins = json.loads((build_neqo.ROOT / 'scripts' / (lock + '.lock.json')).read_text())['source_patch']
                patch = build_neqo.ROOT / 'rust/patches' / (name + '.patch')
                self.assertEqual(hashlib.sha256(patch.read_bytes()).hexdigest(), pins['sha256'])
                paths = [line[6:] for line in patch.read_text().splitlines() if line.startswith('+++ b/')]
                self.assertCountEqual(paths, [item['source_path'] for item in [pins, *pins['additional_sources']]])
                self.assertEqual(len(set(paths)), 7)
                for item in pins['additional_sources']:
                    self.assertNotEqual(item['before_sha256'], item['after_sha256'])

    def test_transitive_protocol_and_compiler_pin_drift(self):
        lock = json.loads(build_neqo.LOCK.read_text())
        cargo = tomllib.loads((build_neqo.CRATE / 'Cargo.lock').read_text())
        for name in ('neqo-common', 'neqo-qpack', 'neqo-transport'):
            with self.subTest(name=name):
                changed = copy.deepcopy(cargo)
                next(p for p in changed['package'] if p['name'] == name)['source'] += '-drift'
                real_loads = tomllib.loads
                original = (build_neqo.CRATE / 'Cargo.lock').read_text()
                with mock.patch.object(build_neqo.tomllib, 'loads', side_effect=lambda text: changed if text == original else real_loads(text)):
                    with self.assertRaisesRegex(ValueError, name):
                        build_neqo.validate_lock(lock)
        changed = dict(lock, rust_toolchain='0.0.0')
        with self.assertRaisesRegex(ValueError, 'toolchain'):
            build_neqo.validate_lock(changed)

    def test_go_api_pin_drift_is_rejected(self):
        lock = json.loads(build_neqo.LOCK.read_text())
        actual = Path.read_text
        def read(path, *args, **kwargs):
            text = actual(path, *args, **kwargs)
            if path == build_neqo.ROOT / 'internal/neqo/api.go':
                text = text.replace(lock['neqo_commit'], '0' * 40)
            return text
        with mock.patch.object(Path, 'read_text', read):
            with self.assertRaisesRegex(ValueError, 'API Revision'):
                build_neqo.validate_lock(lock)

    def test_current_cargo_and_runtime_pins_agree(self):
        lock = json.loads(build_neqo.LOCK.read_text())
        build_neqo.validate_lock(lock)
        lock['neqo_commit'] = '0' * 40
        with self.assertRaisesRegex(ValueError, 'neqo-http3'):
            build_neqo.validate_lock(lock)

    def test_bad_download_does_not_replace_verified_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'nspr.deb'
            path.write_bytes(b'old')
            with mock.patch('urllib.request.urlopen', return_value=io.BytesIO(b'bad archive')):
                with self.assertRaises(ValueError):
                    build_neqo.download('https://invalid.test/headers', path, '0' * 64)
            self.assertEqual(path.read_bytes(), b'old')
            self.assertFalse(path.with_suffix('.part').exists())

    def test_pinned_nspr_mirror_fallback_keeps_expected_hash(self):
        url = 'https://archive.ubuntu.com/ubuntu' + build_neqo.NSPR_PACKAGE
        data = b'hash-pinned NSPR fixture'
        expected = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'headers.deb'
            unavailable = build_neqo.urllib.error.HTTPError(url, 403, 'Forbidden', {}, None)
            with mock.patch('urllib.request.urlopen', side_effect=[unavailable, io.BytesIO(data)]) as fetch:
                build_neqo.download(url, target, expected)
            self.assertEqual(target.read_bytes(), data)
            self.assertEqual(fetch.call_count, 2)
            self.assertFalse(target.with_suffix('.part').exists())

    def test_pinned_nspr_mirror_hash_mismatch_fails_closed(self):
        url = 'https://archive.ubuntu.com/ubuntu' + build_neqo.NSPR_PACKAGE
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'headers.deb'
            with mock.patch('urllib.request.urlopen', return_value=io.BytesIO(b'untrusted')):
                with self.assertRaises(ValueError):
                    build_neqo.download(url, target, '0' * 64)
            self.assertFalse(target.exists())
            self.assertFalse(target.with_suffix('.part').exists())

    def test_pinned_nspr_retries_interrupted_response_body(self):
        url = 'https://archive.ubuntu.com/ubuntu' + build_neqo.NSPR_PACKAGE
        data = b'hash-pinned NSPR fixture'
        expected = hashlib.sha256(data).hexdigest()
        for error in (TimeoutError('read timeout'), build_neqo.http.client.IncompleteRead(b'')):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / 'headers.deb'
                with mock.MagicMock() as response:
                    response.__enter__.return_value.read.side_effect = [b'partial', error]
                    with mock.patch('urllib.request.urlopen', side_effect=[response, io.BytesIO(data)]) as fetch:
                        build_neqo.download(url, target, expected)
                self.assertEqual(target.read_bytes(), data)
                self.assertEqual(fetch.call_count, 2)
                self.assertFalse(target.with_suffix('.part').exists())

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('cc', 'ar', 'objcopy', 'readelf')),
                         'requires a compiler and binutils')
    def test_cgo_archive_removes_bitcode_metadata_and_retains_native_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'bridge.c'
            source.write_text('int bridge(void) { return 42; }\n')
            obj = root / 'bridge.o'
            subprocess.run(['cc', '-c', source, '-o', obj], check=True)
            metadata = root / 'metadata'
            metadata.write_bytes(b'fixture metadata')
            subprocess.run(['objcopy', '--add-section', f'.llvmbc={metadata}',
                            '--add-section', f'.llvmcmd={metadata}', obj], check=True)
            archive = root / 'libbridge.a'
            subprocess.run(['ar', 'rcs', archive, obj], check=True)

            cgo_archive = root / 'cgo' / archive.name
            build_neqo.prepare_cgo_archive(archive, cgo_archive)
            original_sections = subprocess.check_output(['readelf', '-SW', archive], text=True)
            cgo_sections = subprocess.check_output(['readelf', '-SW', cgo_archive], text=True)
            for section in ('.llvmbc', '.llvmcmd'):
                self.assertIn(section, original_sections)
                self.assertNotIn(section, cgo_sections)

            caller = root / 'caller.c'
            caller.write_text('int bridge(void); int main(void) { return bridge() != 42; }\n')
            executable = root / 'caller'
            subprocess.run(['cc', caller, cgo_archive, '-o', executable], check=True)
            subprocess.run([executable], check=True)

    def test_reuse_license_directory_exports_attribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / 'crate'
            (crate / 'LICENSES').mkdir(parents=True)
            (crate / 'LICENSES/MIT.txt').write_text('MIT license text')
            (crate / 'README.md').write_text('SPDX-FileCopyrightText: example author')
            metadata = {'resolve': {'nodes': [{'id': 'crate'}]}, 'packages': [{'id': 'crate', 'name': 'fixture', 'version': '1', 'license': 'MIT', 'manifest_path': str(crate / 'Cargo.toml'), 'source': None}]}
            out = root / 'out'
            out.mkdir()
            with mock.patch('subprocess.check_output', return_value=json.dumps(metadata).encode()):
                build_neqo.export_licenses(out, {})
            self.assertEqual((out / 'licenses/fixture-1/MIT.txt').read_text(), 'MIT license text')
            self.assertIn('author', (out / 'licenses/fixture-1/README.md').read_text())
            manifest = json.loads((out / 'rust-dependencies.json').read_text())
            self.assertEqual(manifest['packages'][0]['license_files'],
                             {'MIT.txt': hashlib.sha256(b'MIT license text').hexdigest()})

    def test_license_collection_stops_at_source_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checkout = root / 'checkout'
            crate = checkout / 'member'
            crate.mkdir(parents=True)
            (checkout / '.git').mkdir()
            (root / 'NOTICE').write_text('unrelated notice')
            (checkout / 'LICENSE').write_text('workspace license')
            package = dict(id='crate', name='fixture', version='1', license='MIT',
                           manifest_path=str(crate / 'Cargo.toml'), source='git+https://example.invalid/repo')
            metadata = {'resolve': {'nodes': [{'id': 'crate'}]}, 'packages': [package]}

            def collect(name):
                out = root / name
                out.mkdir()
                with mock.patch('subprocess.check_output', return_value=json.dumps(metadata).encode()):
                    build_neqo.export_licenses(out, {})
                return out / 'licenses/fixture-1'

            self.assertEqual((collect('git') / 'LICENSE').read_text(), 'workspace license')
            package['source'] = 'registry+https://example.invalid'
            with self.assertRaisesRegex(ValueError, 'missing license'):
                collect('registry')
            package['license_file'] = '../../NOTICE'
            with self.assertRaisesRegex(ValueError, 'invalid license'):
                collect('escape')
            package.update(source='git+https://example.invalid/repo', license_file=None)
            (checkout / 'LICENSE').unlink()
            with self.assertRaisesRegex(ValueError, 'missing license'):
                collect('no-license')

    def test_explicit_cargo_license_file_with_nonstandard_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / 'crate'
            crate.mkdir()
            (root / 'notice.log').write_text('unrelated build log')
            (crate / 'legal.txt').write_text('fixture license text')
            metadata = {'resolve': {'nodes': [{'id': 'crate'}]},
                        'packages': [{'id': 'crate', 'name': 'fixture', 'version': '1',
                                      'license': None, 'license_file': 'legal.txt',
                                      'manifest_path': str(crate / 'Cargo.toml'), 'source': None}]}
            out = root / 'out'
            out.mkdir()
            with mock.patch('subprocess.check_output', return_value=json.dumps(metadata).encode()):
                build_neqo.export_licenses(out, {})
            manifest = json.loads((out / 'rust-dependencies.json').read_text())
            self.assertEqual(manifest['packages'][0]['license_files'],
                             {'legal.txt': hashlib.sha256(b'fixture license text').hexdigest()})


if __name__ == '__main__':
    unittest.main()
