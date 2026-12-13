"""Checks for the local publication guard. No network, root or dependency needed.

The private names behind the digests of the guard never appear here: the tests swap
the digests for those of invented words and check the mechanism, and only a hash of
the sorted digests is pinned. Home paths, the synced folder name and key headers are
assembled at run time, so that this file passes the guard.
Listing tests use a throwaway git repository in a temporary folder, filled through
plumbing commands; they are skipped when git is not installed.
"""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unicodedata
import unittest
from unittest import mock

GUARD = Path(__file__).resolve().with_name('check-source.py')


def load_guard():
    # Compiled from its source, so that no bytecode is written next to the guard.
    module = types.ModuleType('check_source')
    module.__file__ = str(GUARD)
    exec(compile(GUARD.read_bytes(), str(GUARD), 'exec'), module.__dict__)
    return module


guard = load_guard()

# Invented names, as the guard stores them: casefolded, NFC, separators removed.
TEST_NAMES = ['zorglubquux', 'xq7vb9', 'relaisdécoute', 'grösse']
TEST_DIGESTS = {hashlib.sha256(unicodedata.normalize('NFC', name).encode()).hexdigest()
                for name in TEST_NAMES}
PRIVATE_NAME = 'internal reference: private name'
HOME_PATH = 'internal reference: personal home path'
SYNCED = 'internal reference: synced folder'
IN_NAME = 'internal reference in file name: '
FORBIDDEN = 'forbidden runtime/credential file'
DEPS = 'prototypes/dns-personnel-macos/scripts/portable_deps.py'
FOLDER = 'Drop' + 'box'
SLASH, BACK = '/', '\\'


def home(separator, name):
    return separator + 'Users' + separator + name


class GuardCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        # Real path: on macOS the temporary folder is reached through /var -> private/var.
        self.base = Path(os.path.realpath(temporary.name))
        self.root = self.base / 'tree'
        self.root.mkdir()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return name

    def findings(self, *names):
        return guard.check(self.root, list(names), TEST_DIGESTS)[1]


class PrivateNameTests(GuardCase):
    def assertFlagged(self, text, flagged):
        name = self.write('case.txt', text + '\n')
        expected = [('case.txt:1', PRIVATE_NAME)] if flagged else []
        self.assertEqual(self.findings(name), expected)

    def test_case_and_separators_make_no_difference(self):
        for text in ['Zorglub Quux', 'zorglub-quux', 'ZORGLUB_QUUX', 'ZorglubQuux',
                     'zorglub:quux', 'Zorglub\nQuux', 'XQ7VB9', 'build_xq7vb9_v2']:
            with self.subTest(text=text):
                self.assertFlagged(text, True)

    def test_accents_typographic_apostrophe_and_casefolding(self):
        decomposed = unicodedata.normalize('NFD', 'relais d’écoute')
        self.assertNotEqual(decomposed, unicodedata.normalize('NFC', decomposed))
        for text in ['relais d’écoute', "relais d'écoute", 'RELAIS D’ÉCOUTE', decomposed,
                     'Größe', 'GRÖSSE']:
            with self.subTest(text=text):
                self.assertFlagged(text, True)

    def test_glued_names_are_cut_at_case_and_digit_changes(self):
        # Cut before casefolding: a lowercase letter followed by an uppercase one, a letter
        # next to a digit. One to three neighbouring parts are joined, across tokens too.
        decomposed = unicodedata.normalize('NFD', 'relaisDécoute2')
        for text in ['ZorglubQuuxSession', 'class ZorglubQuuxSession:', 'zorglubquux2', 'ZORGLUBQUUX2',
                     '2ZORGLUBQUUX', 'v2ZorglubQuux', 'Zorglub QuuxSession', 'relais d’ÉcouteSession',
                     'relaisDécoute2', decomposed, 'GrößeX', 'StraßeZorglubQuux']:
            with self.subTest(text=text):
                self.assertFlagged(text, True)

    def test_longer_words_and_wider_joins_do_not_match(self):
        for text in ['zorglubquuxe', 'zorglub quuxe', 'zorglub_x_quux', 'buildxq7vb9', 'ZorglubQuuxe',
                     'zorglubquuxe2', 'zor glub qu ux', 'relais écoute', 'zorglub', 'quux']:
            with self.subTest(text=text):
                self.assertFlagged(text, False)

    def test_line_numbers_are_exact(self):
        # Multibyte characters and invalid UTF-8 before the matches must not shift the lines.
        name = self.write('notes.md', ('é' * 40 + '\n').encode() + b'\xff\xfe invalid\n'
                          + (home(SLASH, 'alice') + '/x\ntext Zorglub\nQuux end\nXQ7VB9\n').encode())
        self.assertEqual(self.findings(name), [('notes.md:3', HOME_PATH), ('notes.md:4', PRIVATE_NAME),
                                               ('notes.md:6', PRIVATE_NAME)])

    def test_invalid_utf8_is_read_with_replacement(self):
        # An invalid byte ends the token before it, as a separator would.
        name = self.write('id.txt', b'id=xq7vb9\xffabc\n')
        self.assertEqual(self.findings(name), [('id.txt:1', PRIVATE_NAME)])

    def test_binary_files_join_tokens_across_short_separators_only(self):
        # A NUL byte makes the file binary: there, a token still matches alone, two tokens join
        # only across one to three ASCII spaces, tabs, line breaks or punctuation marks or a
        # typographic apostrophe, and tokens are not cut into parts. A text file joins them all.
        joined = [b'Zorglub Quux', b'Zorglub\t Quux', b"zorglub-_'quux", 'relais d’écoute'.encode(),
                  b'\xff\x01XQ7VB9\xc3']
        apart = [b'Zorglub\xffQuux', b'Zorglub\x01Quux', b'Zorglub\x0bQuux', b'Zorglub\x0cQuux',
                 b'Zorglub ---Quux', b'ZorglubQuuxSession']
        cases = b'\n'.join(joined + apart) + b'\n'
        # Nor does a NUL byte, which would make the text file binary.
        binary = self.write('blob.bin', b'\x89PNG\r\n\x1a\n\x00\n' + cases + b'Zorglub\x00Quux\n')
        self.assertEqual(self.findings(binary), [(f'blob.bin:{line}', PRIVATE_NAME) for line in range(4, 9)])
        text = self.write('blob.txt', cases)
        self.assertEqual(self.findings(text), [(f'blob.txt:{line}', PRIVATE_NAME) for line in range(1, 12)])
        # A NUL byte anywhere makes the file binary, not only near its start.
        late = self.write('late.bin', b'filler\n' * 1400 + b'Zorglub\x01Quux\n\x00\n')
        self.assertEqual(self.findings(late), [])


class HomePathTests(GuardCase):
    FLAGGED = [
        home(SLASH, 'alice') + '/Code',
        'C:' + home(BACK, 'admin') + BACK + 'AppData',
        'let p = "C:' + home(BACK * 2, 'alice') + BACK * 2 + 'AppData";',
        '{"p": "' + home(BACK + SLASH, 'alice') + BACK + SLASH + 'x"}',
        home(SLASH * 2, 'alice'),
        home(SLASH, 'émile') + '/x',
        'C:' + home(SLASH, 'alice'),
        home(SLASH, 'Jean Dupont') + '/x',
        home(SLASH, '.alice'),
        home(SLASH, '-alice'),
        home(SLASH, '_korbendns.bak'),
        home(SLASH, '_korbendnsX'),
    ]
    PASSING = [home(SLASH, '_korbendns'), home(SLASH, '_korbendns') + '/Library',
               home(SLASH, ' '), "'" + home(SLASH, "'")]

    def test_home_folders_are_flagged_in_every_form(self):
        for text in self.FLAGGED:
            with self.subTest(text=text):
                name = self.write('path.txt', text + '\n')
                self.assertEqual(self.findings(name), [('path.txt:1', HOME_PATH)])

    def test_engine_account_and_bare_folder_pass(self):
        for text in self.PASSING:
            with self.subTest(text=text):
                self.assertEqual(self.findings(self.write('path.txt', text + '\n')), [])


class ExceptionTests(GuardCase):
    def test_only_the_listed_snippets_pass_in_portable_deps(self):
        self.write(DEPS, (f"if '{FOLDER}' in str(path):\n"
                          '    raise SystemExit(1)\n'
                          f"if b'{FOLDER}' in data:\n"
                          f"WORK = '{home(SLASH, 'alice')}/{FOLDER}/x'\n"
                          f"OTHER = '{FOLDER}' in str(other)\n"
                          f"LOUD = '{FOLDER.upper()}'\n"))
        self.assertEqual(self.findings(DEPS), [
            (DEPS + ':4', SYNCED), (DEPS + ':5', SYNCED), (DEPS + ':6', SYNCED), (DEPS + ':4', HOME_PATH)])

    def test_the_same_snippet_elsewhere_is_flagged(self):
        name = self.write('prototypes/other.py', f"if '{FOLDER}' in str(path): pass\n")
        self.assertEqual(self.findings(name), [('prototypes/other.py:1', SYNCED)])

    def test_a_snippet_must_hold_the_whole_match(self):
        name = self.write('notes/sync.txt', f"x = '{FOLDER}'\n")
        with mock.patch.dict(guard.allowed, {name: [b"x = 'Drop"]}):
            self.assertEqual(self.findings(name), [(name + ':1', SYNCED)])
        with mock.patch.dict(guard.allowed, {name: [f"x = '{FOLDER}'".encode()]}):
            self.assertEqual(self.findings(name), [])


class FileTests(GuardCase):
    def test_forbidden_names_symlinks_keys_and_deleted_files(self):
        names = [self.write('evidence/run.json', '{}\n'), self.write('.env.local', 'A=1\n'),
                 self.write('certs/server.pem', 'x\n'), self.write('key.txt', '-----BEGIN ' + 'PRIVATE KEY-----\n'),
                 self.write('kept.txt', 'clean\n'), 'deleted.txt', 'kept.txt/deleted.txt', 'evidence/deleted.json']
        if hasattr(os, 'symlink'):
            os.symlink('kept.txt', self.root / 'link')
            os.symlink('missing.txt', self.root / 'dangling')
            names += ['link', 'dangling']
        count, failures = guard.check(self.root, names, TEST_DIGESTS)
        # A forbidden name stays a finding while it is listed, even once deleted from the tree.
        # A deleted file may also have a file where its folder was.
        expected = [('evidence/run.json', FORBIDDEN), ('.env.local', FORBIDDEN), ('certs/server.pem', FORBIDDEN),
                    ('key.txt', 'credential/private-key format'), ('evidence/deleted.json', FORBIDDEN)]
        if 'link' in names:
            # Even a link that leads nowhere is reported, not taken for a deleted file.
            expected += [('link', 'symbolic link'), ('dangling', 'symbolic link')]
        self.assertEqual((count, failures), (2, expected))

    def test_file_names_are_checked_too(self):
        # Clean contents: only the paths, read from the root, give findings, deleted and
        # forbidden files included.
        names = [self.write('docs/zorglub-quux.md', 'clean\n'), self.write('src/ZorglubQuuxSession.rs', 'clean\n'),
                 self.write('fixtures' + home(SLASH, 'alice') + '/notes.txt', 'clean\n'),
                 self.write(home(SLASH, 'bob')[1:] + '/notes.txt', 'clean\n'),
                 self.write('sync/' + FOLDER + '-notes.txt', 'clean\n'), 'gone/xq7vb9.txt',
                 self.write('evidence/grösse.json', '{}\n'), self.write('docs/clean.md', 'clean\n')]
        self.assertEqual(guard.check(self.root, names, TEST_DIGESTS), (6, [
            (names[0], IN_NAME + 'private name'), (names[1], IN_NAME + 'private name'),
            (names[2], IN_NAME + 'personal home path'), (names[3], IN_NAME + 'personal home path'),
            (names[4], IN_NAME + 'synced folder'), (names[5], IN_NAME + 'private name'),
            (names[6], IN_NAME + 'private name'), (names[6], FORBIDDEN)]))
        # The exceptions listed for a file hold for its path as well.
        with mock.patch.dict(guard.allowed, {names[4]: [('/' + FOLDER + '-').encode()]}):
            self.assertEqual(self.findings(names[4]), [])

    @unittest.skipIf(not hasattr(os, 'geteuid') or os.geteuid() == 0, 'needs POSIX permissions, not root')
    def test_an_unreadable_listed_file_stops_the_guard(self):
        name = self.write('locked/notes.txt', 'clean\n')
        os.chmod(self.root / 'locked', 0)
        self.addCleanup(os.chmod, self.root / 'locked', 0o755)
        with self.assertRaises(PermissionError):
            guard.check(self.root, [name], TEST_DIGESTS)

    def test_the_guard_and_these_tests_pass_their_own_checks(self):
        for path in (GUARD, Path(__file__).resolve()):
            with self.subTest(path=path.name):
                data = path.read_bytes()
                self.assertEqual(list(guard.references('tools/' + path.name, data)), [])
                self.assertFalse(any(re.search(pattern, data) for pattern in guard.patterns))

    def test_private_names_are_stored_as_digests(self):
        self.assertEqual(len(guard.private), 7)
        for value in guard.private:
            self.assertRegex(value, r'\A[0-9a-f]{64}\Z')
        # Changing, adding or removing a digest changes this pin.
        pin = hashlib.sha256('\n'.join(sorted(guard.private)).encode()).hexdigest()
        self.assertEqual(pin, '8c8e477c86a7e61f681f8d4f57c057a4c47b66d3272f7e1c9c499f9ebd5d2585')


@unittest.skipUnless(shutil.which('git'), 'git is not installed')
class ListingTests(GuardCase):
    def setUp(self):
        super().setUp()
        settings = self.base / 'settings'
        settings.mkdir()
        # A neutral git: no user or system configuration, no repository inherited from the caller.
        environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        environment.update(HOME=str(settings), XDG_CONFIG_HOME=str(settings), GIT_CONFIG_NOSYSTEM='1')
        patcher = mock.patch.dict(os.environ, environment, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.git('-c', 'init.defaultBranch=main', 'init', '-q', '.')

    def git(self, *arguments, data=None):
        return subprocess.run(['git', *arguments], cwd=self.root, input=data, capture_output=True,
                              check=True).stdout.decode()

    def index(self, name, content, stages=(0,)):
        # Plumbing: index entries without staging anything from the working tree.
        blob = self.git('hash-object', '-w', '--stdin', data=content).strip().encode()
        path = name if isinstance(name, bytes) else name.encode()
        entries = b''.join(b'100644 %s %d\t%s\n' % (blob, stage, path) for stage in stages)
        self.git('update-index', '--index-info', data=entries)

    def test_untracked_files_are_checked_once_and_deleted_ones_skipped(self):
        self.index('kept.txt', b'clean\n')
        self.write('kept.txt', 'clean\n')
        self.index('gone.txt', b'old\n')
        self.index('merge.txt', b'base\n', stages=(1, 2, 3))
        self.write('merge.txt', home(SLASH, 'alice') + '\n')
        self.write('.gitignore', 'ignored.log\n')
        self.write('ignored.log', home(SLASH, 'alice') + '\n')
        self.write('notes/new.md', 'draft\nZorglub Quux\n')
        self.git('init', '-q', 'nested')
        self.assertEqual(guard.listed(self.root),
                         ['.gitignore', 'gone.txt', 'kept.txt', 'merge.txt', 'nested/', 'notes/new.md'])
        self.assertEqual(guard.check(self.root, digests=TEST_DIGESTS), (4, [
            ('merge.txt:1', HOME_PATH), ('nested/', 'not a regular file'), ('notes/new.md:2', PRIVATE_NAME)]))

    def test_non_ascii_names_are_read(self):
        self.index('notes/réunion.md', b'Zorglub Quux\n')
        self.write('notes/réunion.md', 'Zorglub Quux\n')
        self.write('docs/über.txt', 'XQ7VB9\n')
        self.assertEqual(guard.listed(self.root), ['docs/über.txt', 'notes/réunion.md'])
        self.assertEqual(guard.check(self.root, digests=TEST_DIGESTS), (2, [
            ('docs/über.txt:1', PRIVATE_NAME), ('notes/réunion.md:1', PRIVATE_NAME)]))

    @unittest.skipIf(os.name == 'nt', 'file names are not bytes on Windows')
    def test_names_that_are_not_utf8_are_kept_whole(self):
        # Only in the index: such a name cannot be created on every file system.
        name = ('fixtures' + home(SLASH, 'al')).encode() + b'\xffce/notes.txt'
        self.index(name, b'old\n')
        self.assertEqual(guard.listed(self.root), [os.fsdecode(name)])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertIs(guard.main(self.root), True)
        self.assertEqual(output.getvalue(), 'FAIL fixtures' + home(SLASH, 'al') + '\\udcffce/notes.txt ' + IN_NAME
                         + 'personal home path\nSource files checked: 0 findings: 1\n')

    def test_main_prints_findings_and_returns_the_status(self):
        self.write('clean.txt', 'nothing here\n')
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertIs(guard.main(self.root), False)
        self.assertEqual(output.getvalue(), 'Source files checked: 1 findings: 0\n')
        self.write('new.txt', home(SLASH, 'alice') + '\n' + home(BACK, 'bob') + '\n')
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertIs(guard.main(self.root), True)
        self.assertEqual(output.getvalue(), 'FAIL new.txt:1 ' + HOME_PATH + '\nFAIL new.txt:2 ' + HOME_PATH
                         + '\nSource files checked: 2 findings: 2\n')

    def test_script_exit_status(self):
        script = self.root / 'tools' / 'check-source.py'
        script.parent.mkdir()
        shutil.copyfile(GUARD, script)
        command = [sys.executable, '-B', str(script)]
        run = subprocess.run(command, cwd=self.base, capture_output=True, text=True)
        self.assertEqual((run.returncode, run.stdout), (0, 'Source files checked: 1 findings: 0\n'))
        self.write('docs/notes.md', 'see ' + home(BACK, 'alice') + '\nand ' + home(SLASH, 'bob') + '\n')
        run = subprocess.run(command, cwd=self.base, capture_output=True, text=True)
        self.assertEqual((run.returncode, run.stdout),
                         (1, 'FAIL docs/notes.md:1 ' + HOME_PATH + '\nFAIL docs/notes.md:2 ' + HOME_PATH
                          + '\nSource files checked: 2 findings: 2\n'))


if __name__ == '__main__':
    unittest.main()
