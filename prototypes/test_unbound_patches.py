"""Fail-closed patch identity and stale-runtime packaging regressions."""
import json
from pathlib import Path
import tempfile
import unittest

import unbound_patches as patches


class PatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kdns-patch-test-')
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'worker.c').write_text('before\n')
        self.folder = self.root / 'patches'
        self.folder.mkdir()
        patch = self.folder / 'worker.patch'
        patch.write_text('--- a/worker.c\n+++ b/worker.c\n@@ -1 +1 @@\n-before\n+after\n')
        after = self.root / 'after'
        after.write_text('after\n')
        self.entry = dict(version='1.26.3', filename=patch.name,
                          patch_sha256=patches.digest(patch), target='worker.c',
                          before_sha256=patches.digest(self.source / 'worker.c'),
                          after_sha256=patches.digest(after))
        self.save()

    def tearDown(self):
        self.temp.cleanup()

    def save(self):
        (self.folder / 'manifest.json').write_text(json.dumps([self.entry]))

    def test_reviewed_production_identity(self):
        values = patches.records()
        self.assertEqual([entry['target'] for entry in values], [
            'daemon/worker.c',
            'services/outside_network.c',
            'services/outside_network.h',
            'services/listen_dnsport.c',
        ])

    def test_exact_application_and_double_application_rejected(self):
        patches.apply('unbound', self.source, self.folder)
        self.assertEqual((self.source / 'worker.c').read_text(), 'after\n')
        with self.assertRaises(RuntimeError):
            patches.apply('unbound', self.source, self.folder)

    def test_changed_patch_rejected_before_mutation(self):
        (self.folder / 'worker.patch').write_text('changed\n')
        with self.assertRaises(RuntimeError):
            patches.apply('unbound', self.source, self.folder)
        self.assertEqual((self.source / 'worker.c').read_text(), 'before\n')

    def test_changed_upstream_rejected_before_mutation(self):
        (self.source / 'worker.c').write_text('unexpected upstream\n')
        with self.assertRaises(RuntimeError):
            patches.apply('unbound', self.source, self.folder)
        self.assertEqual((self.source / 'worker.c').read_text(), 'unexpected upstream\n')

    def test_unexpected_result_rejected(self):
        self.entry['after_sha256'] = '0' * 64
        self.save()
        with self.assertRaises(RuntimeError):
            patches.apply('unbound', self.source, self.folder)

    def test_no_path_escape_or_new_upstream_accepted(self):
        for key, value in [('target', '../worker.c'), ('filename', '../worker.patch'), ('version', '1.26.4')]:
            original = self.entry[key]
            self.entry[key] = value
            self.save()
            with self.assertRaises(RuntimeError):
                patches.records(folder=self.folder)
            self.entry[key] = original

    def test_other_dependencies_unchanged(self):
        self.assertEqual(patches.apply('ldns', self.source, self.folder), [])
        self.assertEqual((self.source / 'worker.c').read_text(), 'before\n')

    def test_stale_and_tampered_runtime_rejected_on_every_platform(self):
        for suffix in ['', '.exe']:
            for name in patches.BINARIES:
                (self.root / (name + suffix)).write_bytes(b'rebuilt-engine')
            record = dict(patches=patches.records(), binaries=patches.binary_records(self.root, suffix))
            patches.verify_runtime(record, self.root, suffix)
            with self.assertRaises(RuntimeError):
                patches.verify_runtime(dict(record, patches=[]), self.root, suffix)
            (self.root / ('unbound' + suffix)).write_bytes(b'old-engine')
            with self.assertRaises(RuntimeError):
                patches.verify_runtime(record, self.root, suffix)


if __name__ == '__main__':
    unittest.main()
