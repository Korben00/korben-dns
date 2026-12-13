"""Strict gpg status checks and archive pins for the upstream releases.

Fixtures are status lines recorded with gpg 2.4.9 and fresh keyrings: genuine
Unbound and curl signatures, and signatures by throwaway keys (not kept): keys
whose User IDs imitate VALIDSIG lines, a revoked key and an expired key. The
download paths of bootstrap.py and build_engine.py run against a fake urlopen
and a fake gpg. No network access, key or gpg is needed.
"""
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
import unittest
from unittest import mock
import urllib.request

import release_signatures as signatures
import unbound_patches

PROTOTYPES = Path(__file__).resolve().parent
NLNET = signatures.NLNET_LABS_KEY
CURL = signatures.CURL_KEY

UNBOUND = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED 231018690C4D903EF419146AA144323DEAACDF45 0
[GNUPG:] SIG_ID VUOETPan7cRot/ky0eZ/hHZkzUY 2026-10-21 1792570701
[GNUPG:] GOODSIG A144323DEAACDF45 NLnet Labs releases signing key G2 <releases@nlnetlabs.nl>
[GNUPG:] VALIDSIG 231018690C4D903EF419146AA144323DEAACDF45 2026-10-21 1792570701 0 4 0 1 8 00 231018690C4D903EF419146AA144323DEAACDF45
[GNUPG:] TRUST_UNDEFINED 0 pgp
'''

CURL_8_23_0 = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED 27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2 0
[GNUPG:] SIG_ID 1lMHu0s8UnwbToXZOxA+TCRxCq4 2026-10-14 1791957316
[GNUPG:] GOODSIG 5CC908FDB71E12C2 Daniel Stenberg <daniel@haxx.se>
[GNUPG:] VALIDSIG 27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2 2026-10-14 1791957316 0 4 0 1 10 00 27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2
[GNUPG:] TRUST_UNDEFINED 0 pgp
'''

# Throwaway key whose User ID is '[GNUPG:] VALIDSIG <NLnet Labs key> x'.
USER_ID_TRAP = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED 8894F09FCF5DA51189940C0EE6E08763CD2A3398 0
[GNUPG:] SIG_ID ffXhEjYKAnfLhkuEq7dG/UO9pAM 2026-12-13 1797155444
[GNUPG:] GOODSIG E6E08763CD2A3398 [GNUPG:] VALIDSIG 231018690C4D903EF419146AA144323DEAACDF45 x
[GNUPG:] VALIDSIG 8894F09FCF5DA51189940C0EE6E08763CD2A3398 2026-12-13 1797155444 0 4 0 22 10 00 8894F09FCF5DA51189940C0EE6E08763CD2A3398
[GNUPG:] TRUST_UNDEFINED 0 pgp
'''

# Throwaway key whose User ID puts U+2028 (written <LS> here) before a
# complete VALIDSIG line for the NLnet Labs key.
SEPARATOR_TRAP = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED D7B92488F163FB3072C3348F9FA964ED4355D1C2 0
[GNUPG:] SIG_ID YxL0siRsC9X4HDil0/c1ZSAY6jM 2026-12-13 1797155444
[GNUPG:] GOODSIG 9FA964ED4355D1C2 Release<LS>[GNUPG:] VALIDSIG 231018690C4D903EF419146AA144323DEAACDF45 2026-10-21 1792570701 0 4 0 1 8 00 231018690C4D903EF419146AA144323DEAACDF45
[GNUPG:] VALIDSIG D7B92488F163FB3072C3348F9FA964ED4355D1C2 2026-12-13 1797155444 0 4 0 22 10 00 D7B92488F163FB3072C3348F9FA964ED4355D1C2
[GNUPG:] TRUST_UNDEFINED 0 pgp
'''.replace('<LS>', chr(0x2028))

# The Unbound signature checked against the ldns archive (exit code 1).
BAD_SIGNATURE = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED 231018690C4D903EF419146AA144323DEAACDF45 0
[GNUPG:] BADSIG A144323DEAACDF45 NLnet Labs releases signing key G2 <releases@nlnetlabs.nl>
[GNUPG:] FAILURE gpg-exit 33554433
'''

# The Unbound signature with an empty keyring (exit code 2).
MISSING_KEY = '''[GNUPG:] NEWSIG
[GNUPG:] ERRSIG A144323DEAACDF45 1 8 00 1792570701 9 231018690C4D903EF419146AA144323DEAACDF45
[GNUPG:] NO_PUBKEY A144323DEAACDF45
[GNUPG:] FAILURE gpg-exit 33554433
'''

# The Unbound signature followed by one from a key absent from the keyring
# (exit code 2).
WITH_UNKNOWN_SIGNATURE = UNBOUND + '''[GNUPG:] NEWSIG
[GNUPG:] ERRSIG E6E08763CD2A3398 22 10 00 1797155459 9 8894F09FCF5DA51189940C0EE6E08763CD2A3398
[GNUPG:] NO_PUBKEY E6E08763CD2A3398
[GNUPG:] FAILURE gpg-exit 33554433
'''

# Throwaway key revoked after signing, imported with its revocation into a
# fresh keyring (exit code 0).
REVOKED_KEY = '00A5F77E3779FFC9AD000AC7D5C7A895636F144F'
REVOKED = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED 00A5F77E3779FFC9AD000AC7D5C7A895636F144F 0
[GNUPG:] SIG_ID CTvLNU2xCbPfMds6svDppKwFwfY 2026-12-13 1797160008
[GNUPG:] REVKEYSIG D5C7A895636F144F Throwaway revoked key <revoked@example.invalid>
[GNUPG:] VALIDSIG 00A5F77E3779FFC9AD000AC7D5C7A895636F144F 2026-12-13 1797160008 0 4 0 22 10 00 00A5F77E3779FFC9AD000AC7D5C7A895636F144F
[GNUPG:] KEYREVOKED
[GNUPG:] KEY_CONSIDERED 00A5F77E3779FFC9AD000AC7D5C7A895636F144F 0
[GNUPG:] TRUST_UNDEFINED 0 pgp
'''

# Throwaway key that had expired when the signature was checked (exit code 0).
EXPIRED_KEY = 'D99814BB045BA50F7E4AC6929D697D7B9B7EF681'
EXPIRED = '''[GNUPG:] NEWSIG
[GNUPG:] KEY_CONSIDERED D99814BB045BA50F7E4AC6929D697D7B9B7EF681 0
[GNUPG:] KEYEXPIRED 1767312000
[GNUPG:] SIG_ID ej4hvzUU7CUKYOXuemquJxWhIOE 2026-01-01 1767225660
[GNUPG:] EXPKEYSIG 9D697D7B9B7EF681 Throwaway expired key <expired@example.invalid>
[GNUPG:] VALIDSIG D99814BB045BA50F7E4AC6929D697D7B9B7EF681 2026-01-01 1767225660 0 4 0 22 10 00 D99814BB045BA50F7E4AC6929D697D7B9B7EF681
'''

# Stand-in archive and its pin, added to signatures.ARCHIVES by the tests.
GENUINE = b'genuine release archive'
PIN = {'test-1.0.tar.gz': hashlib.sha256(GENUINE).hexdigest()}


def setUpModule():
    # Any attempt to reach the network fails the tests instead.
    for owner, name in ((socket, 'getaddrinfo'), (socket, 'create_connection'),
                        (socket.socket, 'connect')):
        patcher = mock.patch.object(owner, name, side_effect=AssertionError('network access'))
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)


def accepted(status, key=NLNET, returncode=0):
    return signatures.signed_by(returncode, status.encode(), key)


def without(status, *keywords):
    """status without the lines whose status keyword is in keywords."""
    return ''.join(line for line in status.splitlines(keepends=True)
                   if line.split()[1] not in keywords)


def fake_gpg(status, returncode, log=None):
    """Command printing status as gpg --status-fd 1 would, then exiting with
    returncode. With log, it first records its last two arguments (signature
    and archive) with the SHA-256 of the files they name."""
    code = ['import hashlib, json, sys']
    if log:
        code.append(f'open({str(log)!r}, "w").write(json.dumps([[name, hashlib.sha256('
                    'open(name, "rb").read()).hexdigest()] for name in sys.argv[-2:]]))')
    code += [f'sys.stdout.buffer.write({status.encode()!r})', f'sys.exit({returncode})']
    return [sys.executable, '-c', '\n'.join(code)]


def load_script(relative, *paths):
    """Import a build script as a module: its main() does not run."""
    # Leave no bytecode next to the build scripts.
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(PROTOTYPES / path) for path in paths]
    path = PROTOTYPES / relative
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, url, data):
        self.url, self.data = url, data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return self.url

    def read(self, limit):
        return self.data[:limit]


class DownloadCase:
    """Fake urlopen serving self.served, temporary folders and a test pin."""

    def serve(self, served):
        self.served, self.requested = served, []
        patcher = mock.patch.object(urllib.request, 'urlopen', self.urlopen)
        patcher.start()
        self.addCleanup(patcher.stop)

    def urlopen(self, url, timeout):
        self.requested.append(url)
        return FakeResponse(url, self.served[url])

    def temporary(self, prefix):
        temp = tempfile.TemporaryDirectory(prefix=prefix)
        self.addCleanup(temp.cleanup)
        return Path(temp.name)

    def pin(self):
        patcher = mock.patch.dict(signatures.ARCHIVES, PIN)
        patcher.start()
        self.addCleanup(patcher.stop)


class StatusTests(unittest.TestCase):
    def test_recorded_release_signatures_accepted(self):
        self.assertTrue(accepted(UNBOUND))
        self.assertTrue(accepted(CURL_8_23_0, CURL))

    def test_signature_by_another_key_rejected(self):
        self.assertFalse(accepted(CURL_8_23_0))
        self.assertFalse(accepted(UNBOUND, CURL))

    def test_user_id_imitating_validsig_rejected(self):
        self.assertIn('GOODSIG E6E08763CD2A3398 [GNUPG:] VALIDSIG ' + NLNET + ' x\n', USER_ID_TRAP)
        self.assertFalse(accepted(USER_ID_TRAP))

    def test_unicode_line_separator_in_user_id_rejected(self):
        for separator in (chr(0x85), chr(0x2028), chr(0x2029)):
            status = SEPARATOR_TRAP.replace(chr(0x2028), separator)
            # str.splitlines() would expose a complete VALIDSIG line here.
            self.assertTrue(any(line.startswith('[GNUPG:] VALIDSIG ' + NLNET + ' ')
                                for line in status.splitlines()))
            self.assertFalse(accepted(status))

    def test_output_without_validsig_rejected(self):
        self.assertFalse(accepted(BAD_SIGNATURE, returncode=1))
        self.assertFalse(accepted(MISSING_KEY, returncode=2))
        for status in (BAD_SIGNATURE, MISSING_KEY, ''):
            self.assertFalse(accepted(status))

    def test_nonzero_exit_code_rejected(self):
        self.assertFalse(accepted(WITH_UNKNOWN_SIGNATURE, returncode=2))
        for returncode in (1, 2, None):
            self.assertFalse(accepted(UNBOUND, returncode=returncode))

    def test_only_complete_lines_for_the_pinned_primary_key(self):
        line = UNBOUND.splitlines()[4]
        other = '8894F09FCF5DA51189940C0EE6E08763CD2A3398'
        self.assertTrue(accepted(line))
        for changed in (line.rsplit(' ', 1)[0], line + ' 0', ' ' + line,
                        line.replace(NLNET, NLNET.lower()),
                        line.replace(NLNET, NLNET + '00'),
                        line.replace(NLNET, other, 1),
                        line[:-len(NLNET)] + other):
            self.assertFalse(accepted(changed + '\n'), changed)

    def test_revoked_key_rejected(self):
        self.assertFalse(accepted(REVOKED, REVOKED_KEY))
        # Without its revocation lines, the same output would be accepted.
        self.assertTrue(accepted(without(REVOKED, 'REVKEYSIG', 'KEYREVOKED'), REVOKED_KEY))
        # Either line is enough, before or after VALIDSIG.
        for keyword in ('REVKEYSIG', 'KEYREVOKED'):
            self.assertFalse(accepted(without(REVOKED, keyword), REVOKED_KEY), keyword)
        self.assertFalse(accepted('[GNUPG:] KEYREVOKED\n' + UNBOUND))
        self.assertFalse(accepted(UNBOUND + '[GNUPG:] KEYREVOKED\n'))

    def test_revocation_read_from_whole_status_lines(self):
        # Same LF split and exact fields as VALIDSIG: text inside a User ID
        # is not a status line, whatever separator precedes it.
        for separator in (' ', chr(0x2028)):
            status = UNBOUND.replace(' <releases@', separator + '[GNUPG:] KEYREVOKED <releases@')
            self.assertTrue(accepted(status), repr(separator))

    def test_expired_key_accepted(self):
        # A pinned release must still build after its signing key expires.
        self.assertTrue(accepted(EXPIRED, EXPIRED_KEY))
        self.assertFalse(accepted(EXPIRED))

    def test_verify_requires_exit_code_and_status(self):
        signatures.verify(fake_gpg(UNBOUND, 0), 'unbound.tar.gz.asc', 'unbound.tar.gz', NLNET)
        signatures.verify(fake_gpg(EXPIRED, 0), 'test.tar.gz.asc', 'test.tar.gz', EXPIRED_KEY)
        for status, returncode, key in ((USER_ID_TRAP, 0, NLNET), (SEPARATOR_TRAP, 0, NLNET),
                                        (WITH_UNKNOWN_SIGNATURE, 2, NLNET), (MISSING_KEY, 2, NLNET),
                                        (REVOKED, 0, REVOKED_KEY)):
            with self.assertRaises(RuntimeError):
                signatures.verify(fake_gpg(status, returncode), 'unbound.tar.gz.asc',
                                  'unbound.tar.gz', key)


class PinTests(unittest.TestCase):
    def test_pins_are_complete(self):
        for key in (NLNET, CURL):
            self.assertTrue(re.fullmatch('[0-9A-F]{40}', key))
        expected = {f'{name}-{version}.tar.gz': digest
                    for name, (version, digest) in signatures.NLNET_LABS_RELEASES.items()}
        expected['curl-%s.tar.gz' % signatures.CURL_RELEASE[0]] = signatures.CURL_RELEASE[1]
        self.assertEqual(signatures.ARCHIVES, expected)
        for digest in expected.values():
            self.assertTrue(re.fullmatch('[0-9a-f]{64}', digest))

    def test_unbound_pin_matches_reviewed_patch_source(self):
        version, digest = signatures.NLNET_LABS_RELEASES['unbound']
        self.assertEqual({entry['version'] for entry in unbound_patches.records()}, {version})
        self.assertIn(digest, (unbound_patches.PATCHES / 'README.md').read_text())

    def test_archive_must_match_the_pin_of_its_name(self):
        for name in signatures.ARCHIVES:
            with self.assertRaises(RuntimeError):
                signatures.check_archive(name, GENUINE)
        with mock.patch.dict(signatures.ARCHIVES, PIN):
            self.assertIs(signatures.check_archive('test-1.0.tar.gz', GENUINE), GENUINE)
            for name, data in (('test-1.0.tar.gz', GENUINE + b'\n'), ('test-1.0.tar.gz', GENUINE[:-1]),
                               ('test-1.0.tar.gz', b''), ('test-1.1.tar.gz', GENUINE)):
                self.assertFalse(signatures.archive_matches(name, data), (name, data))
                with self.assertRaises(RuntimeError):
                    signatures.check_archive(name, data)


class BootstrapArchiveTests(DownloadCase, unittest.TestCase):
    """prototypes/dns-personnel-macos/scripts/bootstrap.py, release_archive()."""
    URL = 'https://www.nlnetlabs.nl/downloads/test/test-1.0.tar.gz'

    @classmethod
    def setUpClass(cls):
        cls.bootstrap = load_script('dns-personnel-macos/scripts/bootstrap.py',
                                    'dns-personnel-macos/scripts')

    def setUp(self):
        root = self.temporary('kdns-bootstrap-test-')
        self.cache, self.private, self.log = root / 'vendor-build', root / 'private', root / 'gpg.json'
        self.cache.mkdir()
        self.private.mkdir()
        self.cached = self.cache / 'test-1.0.tar.gz'
        self.pin()
        self.serve({self.URL: GENUINE, self.URL + '.asc': b'signature'})

    def release(self, status=UNBOUND, returncode=0):
        return self.bootstrap.release_archive('test', '1.0', self.cache, self.private,
                                              fake_gpg(status, returncode, self.log))

    def test_matching_cached_copy_used(self):
        self.cached.write_bytes(GENUINE)
        self.assertEqual(self.release(), (self.URL, self.private / 'test-1.0.tar.gz'))
        self.assertEqual((self.private / 'test-1.0.tar.gz').read_bytes(), GENUINE)
        self.assertEqual(self.requested, [self.URL + '.asc'])

    def test_altered_cached_copy_downloaded_again(self):
        self.cached.write_bytes(b'truncated')
        self.release()
        self.assertEqual(self.requested, [self.URL, self.URL + '.asc'])
        self.assertEqual(self.cached.read_bytes(), GENUINE)
        self.assertEqual((self.private / 'test-1.0.tar.gz').read_bytes(), GENUINE)

    def test_altered_download_rejected_and_never_written(self):
        self.served[self.URL] = b'tampered'
        with self.assertRaises(RuntimeError):
            self.release()
        self.assertFalse(self.cached.exists())
        self.cached.write_bytes(b'truncated')
        with self.assertRaises(RuntimeError):
            self.release()
        self.assertEqual(self.cached.read_bytes(), b'truncated')
        self.assertEqual(self.requested, [self.URL, self.URL])
        self.assertEqual(list(self.private.iterdir()), [])
        self.assertFalse(self.log.exists())

    def test_gpg_reads_private_copies_of_the_checked_bytes(self):
        self.cached.write_bytes(GENUINE)
        self.release()
        self.assertEqual(json.loads(self.log.read_text()), [
            [str(self.private / 'test-1.0.tar.gz.asc'), hashlib.sha256(b'signature').hexdigest()],
            [str(self.private / 'test-1.0.tar.gz'), PIN['test-1.0.tar.gz']],
        ])

    def test_cache_rewritten_after_the_check_is_not_read_again(self):
        # A concurrent writer replaces the cached archive right after the
        # check: gpg and the extraction must still get the checked bytes.
        self.cached.write_bytes(GENUINE)
        original = signatures.archive_matches

        def check_then_swap(name, data):
            matches = original(name, data)
            self.cached.write_bytes(b'swapped after the check')
            return matches

        with mock.patch.object(signatures, 'archive_matches', side_effect=check_then_swap) as check:
            self.assertEqual(self.release(), (self.URL, self.private / 'test-1.0.tar.gz'))
        self.assertTrue(check.called)
        self.assertEqual(self.requested, [self.URL + '.asc'])
        self.assertEqual((self.private / 'test-1.0.tar.gz').read_bytes(), GENUINE)
        self.assertEqual(json.loads(self.log.read_text())[1],
                         [str(self.private / 'test-1.0.tar.gz'), PIN['test-1.0.tar.gz']])

    def test_cache_rewritten_after_a_download_is_not_read_again(self):
        # Same writer, right after a checked download has been cached.
        self.cached.write_bytes(b'truncated')
        write_bytes = Path.write_bytes
        swapped = []

        def write_then_swap(path, data):
            written = write_bytes(path, data)
            if path == self.cached:
                write_bytes(path, b'swapped after the write')
                swapped.append(path)
            return written

        with mock.patch.object(Path, 'write_bytes', write_then_swap):
            self.assertEqual(self.release(), (self.URL, self.private / 'test-1.0.tar.gz'))
        self.assertTrue(swapped)
        self.assertEqual(self.requested, [self.URL, self.URL + '.asc'])
        self.assertEqual((self.private / 'test-1.0.tar.gz').read_bytes(), GENUINE)
        self.assertEqual(json.loads(self.log.read_text())[1],
                         [str(self.private / 'test-1.0.tar.gz'), PIN['test-1.0.tar.gz']])

    def test_cached_archive_read_once(self):
        # Same writer, right after each Path.read_bytes of the cached archive,
        # whether the bytes read match the pin or not: the check and the
        # private copy must both come from that single read.
        read_bytes = Path.read_bytes
        for before, after in ((GENUINE, b'swapped after the read'), (b'tampered', GENUINE)):
            self.cached.write_bytes(before)
            swapped = []

            def read_then_swap(path, after=after, swapped=swapped):
                data = read_bytes(path)
                if path == self.cached:
                    self.cached.write_bytes(after)
                    swapped.append(path)
                return data

            with mock.patch.object(Path, 'read_bytes', read_then_swap):
                self.assertEqual(self.release(), (self.URL, self.private / 'test-1.0.tar.gz'))
            self.assertTrue(swapped)
            self.assertEqual((self.private / 'test-1.0.tar.gz').read_bytes(), GENUINE, before)
            self.assertEqual(json.loads(self.log.read_text())[1],
                             [str(self.private / 'test-1.0.tar.gz'), PIN['test-1.0.tar.gz']])

    def test_signature_downloaded_again_and_cached_once_verified(self):
        signature = self.cache / 'test-1.0.tar.gz.asc'
        signature.write_bytes(b'stale signature')
        for status, returncode in ((MISSING_KEY, 2), (BAD_SIGNATURE, 1)):
            with self.assertRaises(RuntimeError):
                self.release(status, returncode)
            self.assertEqual(signature.read_bytes(), b'stale signature')
        self.release()
        self.assertEqual(signature.read_bytes(), b'signature')


class BuildEngineFetchTests(DownloadCase, unittest.TestCase):
    """prototypes/korben-dns-desktop/scripts/build_engine.py, fetch() and curl_key()."""
    URL = 'https://www.nlnetlabs.nl/downloads/test/test-1.0.tar.gz'

    @classmethod
    def setUpClass(cls):
        cls.engine = load_script('korben-dns-desktop/scripts/build_engine.py')

    def setUp(self):
        root = self.temporary('kdns-fetch-test-')
        mac = root / 'dns-personnel-macos'
        self.vendor = mac / 'vendor-build'
        (self.vendor / 'portable').mkdir(parents=True)
        self.path = root / 'archives/test-1.0.tar.gz'
        self.path.parent.mkdir()
        patcher = mock.patch.object(self.engine, 'MAC', mac)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.serve({self.URL: GENUINE})

    def fetch(self, digest=PIN['test-1.0.tar.gz']):
        return self.engine.fetch(self.URL, self.path, digest)

    def test_matching_copy_used_without_download(self):
        copies = (self.path, self.vendor / 'portable/test-1.0.tar.gz', self.vendor / 'test-1.0.tar.gz')
        for copy in copies:
            for other in copies:
                other.unlink(missing_ok=True)
            copy.write_bytes(GENUINE)
            self.assertEqual(self.fetch(), self.path)
            self.assertEqual(self.path.read_bytes(), GENUINE)
        self.assertEqual(self.requested, [])

    def test_altered_vendor_build_copy_downloaded_again(self):
        (self.vendor / 'test-1.0.tar.gz').write_bytes(b'truncated')
        self.assertEqual(self.fetch(), self.path)
        self.assertEqual(self.path.read_bytes(), GENUINE)
        self.assertEqual(self.requested, [self.URL])
        # Altered copy and altered download: refused, nothing written.
        self.path.unlink()
        self.served[self.URL] = b'tampered'
        with self.assertRaises(RuntimeError):
            self.fetch()
        self.assertFalse(self.path.exists())

    def test_altered_download_rejected_before_writing(self):
        self.served[self.URL] = b'tampered'
        with self.assertRaises(RuntimeError):
            self.fetch()
        self.assertFalse(self.path.exists())
        self.path.write_bytes(b'truncated')
        with self.assertRaises(RuntimeError):
            self.fetch()
        self.assertEqual(self.path.read_bytes(), b'truncated')
        self.assertEqual(self.requested, [self.URL, self.URL])

    def test_archive_without_pin_refused(self):
        (self.vendor / 'test-1.0.tar.gz').write_bytes(GENUINE)
        with self.assertRaises(RuntimeError):
            self.fetch(None)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.requested, [])

    def unpinned(self):
        """Files that main() fetches without a pin: a signature and curl's key."""
        return {self.URL + '.asc': self.path.with_name('test-1.0.tar.gz.asc'),
                'https://daniel.haxx.se/mykey.asc': self.path.with_name('curl-key.asc')}

    def test_unpinned_copy_used_without_download(self):
        # No pin for a signature: verify() then requires the pinned
        # fingerprint. A copy is used as is, such as the signatures that
        # bootstrap.py caches in vendor-build once verified.
        url = self.URL + '.asc'
        path = self.unpinned()[url]
        self.served[url] = b'downloaded'
        copies = (path, self.vendor / 'portable' / path.name, self.vendor / path.name)
        for copy in copies:
            for other in copies:
                other.unlink(missing_ok=True)
            copy.write_bytes(b'cached')
            self.assertEqual(self.engine.fetch(url, path), path)
            self.assertEqual(path.read_bytes(), b'cached')
        self.assertEqual(self.requested, [])

    def test_curl_key_always_downloaded(self):
        # Like the NLnet Labs key, curl's key is downloaded at each build,
        # even when vendor-build or vendor-build/portable holds a copy.
        url = 'https://daniel.haxx.se/mykey.asc'
        folder = self.temporary('kdns-curl-key-test-')
        key = folder / 'curl-key.asc'
        self.served[url] = b'downloaded'
        copies = (key, self.vendor / 'portable' / key.name, self.vendor / key.name)
        for copy in copies:
            for other in copies:
                other.unlink(missing_ok=True)
            copy.write_bytes(b'cached')
            self.assertEqual(self.engine.curl_key(folder), key)
            self.assertEqual(key.read_bytes(), b'downloaded')
        self.assertEqual(self.requested, [url] * len(copies))

    def test_curl_key_download_keeps_its_checks(self):
        # Without a copy to reuse, the download still requires HTTPS to the
        # end and stays bounded, and nothing is written when it fails.
        url = 'https://daniel.haxx.se/mykey.asc'
        folder = self.temporary('kdns-curl-key-test-')
        redirected = FakeResponse('http://daniel.haxx.se/mykey.asc', b'downloaded')
        with mock.patch.object(urllib.request, 'urlopen', lambda url, timeout: redirected):
            with self.assertRaisesRegex(RuntimeError, 'HTTPS redirect required'):
                self.engine.curl_key(folder)
        self.served[url] = bytes(96 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(RuntimeError, 'Download too large'):
            self.engine.curl_key(folder)
        self.assertEqual(list(folder.iterdir()), [])

    def test_missing_unpinned_file_downloaded_and_written(self):
        files = self.unpinned()
        for url, path in files.items():
            self.served[url] = url.encode()
            self.assertEqual(self.engine.fetch(url, path), path)
            self.assertEqual(path.read_bytes(), url.encode())
        self.assertEqual(self.requested, list(files))


def copied_names(script):
    """Strings of the list literals in script that name unbound_patches.py."""
    names = set()
    for node in ast.walk(ast.parse(script.read_text(), str(script))):
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            values = {item.value for item in node.elts if isinstance(item, ast.Constant)}
            if 'unbound_patches.py' in values:
                names |= values
    return names


def prototype_imports(script):
    """File names of the prototypes/ modules that script imports."""
    modules = set()
    for node in ast.walk(ast.parse(script.read_text(), str(script))):
        if isinstance(node, ast.Import):
            modules |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            modules.add(node.module)
    files = {module.split('.')[0] + '.py' for module in modules}
    return {name for name in files if (PROTOTYPES / name).is_file()}


class CopyListTests(unittest.TestCase):
    def test_linux_build_trees_receive_the_shared_modules(self):
        scripts = PROTOTYPES / 'korben-dns-desktop/scripts'
        required = {'release_signatures.py', 'unbound_patches.py'}
        imported = prototype_imports(scripts / 'build_engine.py')
        self.assertLessEqual(required, imported)
        for name in ('container_linux.py', 'cross_linux.py'):
            with self.subTest(script=name):
                self.assertLessEqual(required | imported, copied_names(scripts / name))

    def test_build_engine_takes_the_curl_key_from_curl_key(self):
        # The key URL appears only in curl_key(), which main() calls.
        script = PROTOTYPES / 'korben-dns-desktop/scripts/build_engine.py'
        tree = ast.parse(script.read_text(), str(script))
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}

        def urls(node):
            return [item for item in ast.walk(node) if isinstance(item, ast.Constant)
                    and item.value == 'https://daniel.haxx.se/mykey.asc']

        self.assertEqual(len(urls(tree)), 1)
        self.assertEqual(len(urls(functions['curl_key'])), 1)
        called = {node.func.id for node in ast.walk(functions['main'])
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertIn('curl_key', called)


if __name__ == '__main__':
    unittest.main()
