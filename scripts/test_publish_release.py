import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import publish_release as publisher

OLD = 'a' * 40
NEW = 'b' * 40


class Publication(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.full_names = [f'vetroff_0.1.0_linux_{arch}.tar.gz' for arch in ('amd64', 'arm64')]
        self.go_names = [f'vetroff_0.1.0_linux_{arch}_go.tar.gz' for arch in ('amd64', 'arm64')]
        self.names = self.full_names
        for name in self.names:
            (self.root / name).write_bytes(b'verified archive fixture')
        self.notes = self.root / 'notes.md'
        self.notes.write_text('new notes')
        # Historical releases may contain the separate compact Go-core assets.
        self.assets = {1: self.full_names[0], 2: self.full_names[1]}
        self.sha = OLD
        self.fail = None
        self.calls = []

    def gh(self, *args):
        self.calls.append(args)
        if args[:2] == ('repo', 'view'):
            return 'test/repo'
        if args[:2] == ('release', 'upload'):
            for path in args[3:]:
                self.assets[max(self.assets) + 1] = Path(path).name
            return ''
        if args[:2] == ('release', 'edit'):
            if self.fail == 'notes':
                raise RuntimeError('edit failed')
            return ''
        if args[0] != 'api':
            raise AssertionError(args)
        if args[1] == '--method':
            method, path = args[2:4]
            if 'releases/assets/' in path:
                key = int(path.rsplit('/', 1)[1])
                if method == 'DELETE':
                    del self.assets[key]
                else:
                    name = args[5].removeprefix('name=')
                    if name in self.assets.values():
                        raise AssertionError('duplicate asset name')
                    self.assets[key] = name
            elif '/git/refs/' in path:
                self.sha = args[5].removeprefix('sha=')
            else:
                raise AssertionError(args)
            return ''
        path = args[1]
        if '/releases/tags/' in path:
            return json.dumps(dict(id=10, tag_name='v0.1.0', immutable=False, draft=False,
                                   assets=[dict(id=i, name=n) for i, n in self.assets.items()]))
        if '/git/refs/' in path:
            return json.dumps(dict(object=dict(type='commit', sha=self.sha)))
        if path.endswith('/assets'):
            return json.dumps([dict(id=i, name=n) for i, n in self.assets.items()])
        raise AssertionError(args)

    def publish(self, with_tun=False):
        with patch.object(publisher, 'gh', self.gh):
            publisher.publish('v0.1.0', NEW, 'replacement', OLD, self.notes, self.root, with_tun)

    def test_promote_all_core_archives_before_deleting_previous_assets(self):
        self.publish()
        self.assertEqual(NEW, self.sha)
        self.assertEqual(set(self.names), set(self.assets.values()))
        self.assertEqual({3, 4}, set(self.assets))
        self.assertTrue(all(args[2] == 'DELETE' for args in self.calls[-2:]))

    def test_replacement_expands_legacy_archives_to_include_tun(self):
        import tun_release_assets
        extra = tun_release_assets.names('v0.1.0')
        for name in extra:
            (self.root / name).write_bytes(b'verified TUN fixture')
        with patch.object(tun_release_assets, 'verify'):
            self.publish(with_tun=True)
        self.assertEqual(NEW, self.sha)
        self.assertEqual(set(self.names) | extra, set(self.assets.values()))
        self.assertNotIn(1, self.assets)
        self.assertNotIn(2, self.assets)

    def test_replacement_accepts_existing_release_with_separate_tun_assets(self):
        import tun_release_assets
        extra = tun_release_assets.names('v0.1.0')
        for i, name in enumerate(sorted(extra), 3):
            self.assets[i] = name
            (self.root / name).write_bytes(b'verified TUN fixture')
        with patch.object(tun_release_assets, 'verify'):
            self.publish(with_tun=True)
        self.assertEqual(set(self.names) | extra, set(self.assets.values()))
        self.assertEqual(NEW, self.sha)

    def test_replacement_drops_legacy_go_assets(self):
        self.assets.update({3: self.go_names[0], 4: self.go_names[1]})
        self.publish()
        self.assertEqual(set(self.full_names), set(self.assets.values()))
        self.assertEqual(NEW, self.sha)

    def test_failed_promotion_restores_old_names_and_tag(self):
        self.fail = 'notes'
        with self.assertRaisesRegex(RuntimeError, 'edit failed'):
            self.publish()
        self.assertEqual(OLD, self.sha)
        self.assertEqual(self.full_names, [self.assets[1], self.assets[2]])
        self.assertFalse(any('DELETE' in args for args in self.calls))

    def test_rollback_continues_when_one_patch_fails(self):
        self.fail = 'notes'
        failed_once = {'done': False}
        orig_gh = self.gh

        def flaky_gh(*args):
            if (not failed_once['done'] and len(args) >= 6
                    and args[:3] == ('api', '--method', 'PATCH')
                    and '.pending.' in args[5]):
                failed_once['done'] = True
                raise RuntimeError('transient rollback error')
            return orig_gh(*args)

        with patch.object(publisher, 'gh', flaky_gh):
            with self.assertRaisesRegex(RuntimeError, 'edit failed'):
                publisher.publish('v0.1.0', NEW, 'replacement', OLD, self.notes, self.root, False)
        self.assertEqual(OLD, self.sha)
        # Even though one unpromote failed, tag and non-colliding backup were still restored.
        self.assertIn(self.full_names[1], self.assets.values())

    def test_changed_tag_aborts_before_upload(self):
        self.sha = 'c' * 40
        with self.assertRaisesRegex(ValueError, 'tag changed'):
            self.publish()
        self.assertFalse(any(args[:2] == ('release', 'upload') for args in self.calls))

    def test_missing_native_architecture_aborts_without_network(self):
        (self.root / self.full_names[1]).unlink()
        with self.assertRaisesRegex(ValueError, 'exactly two'):
            self.publish()
        self.assertEqual([], self.calls)


    def test_extra_go_archive_aborts_without_network(self):
        (self.root / self.go_names[0]).write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'exactly two'):
            self.publish()
        self.assertEqual([], self.calls)


if __name__ == '__main__':
    unittest.main()
