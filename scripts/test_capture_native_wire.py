import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import capture_native_wire as capture


class PinnedWireInputs(unittest.TestCase):
    def test_preset_compares_only_supported_settings(self):
        reference = json.loads((capture.ROOT / 'docs/measurements/firefox-162.0.1.json').read_text())
        lock = json.loads((capture.ROOT / 'scripts/wire-capture.lock.json').read_text())
        self.assertEqual(reference['firefox_version'], lock['firefox_version'])
        self.assertEqual(reference['firefox_sha256'], lock['firefox_sha256'])
        h2, h3 = reference['h2'], reference['h3']
        preset_h2, preset_h3 = copy.deepcopy(h2), copy.deepcopy(h3)
        preset_h2['hello']['alpn'] = ['h2']
        preset_h3['h3']['settings'] = [s for s in preset_h3['h3']['settings'] if s['id'] in (1, 7)]
        result = capture.compare_firefox_preset(h2, preset_h2, h3, preset_h3)
        self.assertEqual(result['matched']['quic_receive_limits'][4], 24 << 20)
        self.assertNotEqual(result['outside_profile']['firefox'], result['outside_profile']['vetroff'])
        preset_h2['initial_h2_settings'].reverse()
        with self.assertRaisesRegex(ValueError, 'initial_h2_settings'):
            capture.compare_firefox_preset(h2, preset_h2, h3, preset_h3)
        limit = next(p for p in preset_h3['quic']['transport_parameters'] if p['id'] == 5)
        limit['value'] = 128 << 10
        with self.assertRaisesRegex(ValueError, 'quic_receive_limits'):
            capture.compare_firefox_preset(h2, h2, h3, preset_h3)
        preset_h3['quic']['transport_parameters'].remove(limit)
        with self.assertRaisesRegex(ValueError, 'missing'):
            capture.compare_firefox_preset(h2, h2, h3, preset_h3)

    def test_archive_digest_checked_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'archive'
            with mock.patch('urllib.request.urlopen', return_value=io.BytesIO(b'not the pinned binary')):
                with self.assertRaisesRegex(ValueError, 'digest'):
                    capture.download('https://invalid.test/file', p, '0'*64, 1024)

    def test_archive_download_has_size_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch('urllib.request.urlopen', return_value=io.BytesIO(b'x'*20)):
                with self.assertRaisesRegex(ValueError, 'bound'):
                    capture.download('https://invalid.test/file', Path(tmp)/'archive', '0'*64, 10)


if __name__ == '__main__':
    unittest.main()
