"""Checks for private build directories. No network, root or dependency needed.

Another account cannot own a test directory without root: that case uses a
root-owned directory when available and a simulated owner for the parents.
cross_linux.py and build.py run on a copy of their tree: the commands they
would run are recorded, never run. Their tests fail when korben-dns-desktop/scripts
is missing next to this file, unless KORBEN_DNS_TEST_WITHOUT_SCRIPTS=1 skips them.
"""
import contextlib
import io
import os
from pathlib import Path
import runpy
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import private_dirs
from private_dirs import UnsafeDirectory, private_dir

SCRIPTS = Path(__file__).resolve().parent / 'korben-dns-desktop' / 'scripts'
# Only to run this file without the build scripts next to it.
WITHOUT_SCRIPTS = os.environ.get('KORBEN_DNS_TEST_WITHOUT_SCRIPTS') == '1'
# Some access for group or others: read and search, or one bit alone.
OPEN_MODES = (0o750, 0o740, 0o720, 0o710, 0o705, 0o704, 0o702, 0o701)
# What cross_linux.py copies from prototypes/: a trailing / marks a folder.
COPIED = ('korben_dns_version.py', 'korben-dns-version.json', 'unbound_patches.py',
          'release_signatures.py', 'shared/', 'dns-personnel-macos/src/',
          'dns-personnel-macos/resources/', 'dns-personnel-macos/licenses/',
          'dns-personnel-macos/Cargo.toml', 'dns-personnel-macos/Cargo.lock',
          'dns-personnel-macos/LICENSE', 'dns-personnel-macos/NOTICE',
          'dns-personnel-macos/LICENSING.md', 'korben-dns-desktop/package.json',
          'korben-dns-desktop/package-lock.json')
# Absolute links of the stand-in sysroot, made relative by an accepted run.
LINK, ABSOLUTE = 'lib64/ld-linux-x86-64.so.2', '/usr/lib/x86_64-linux-gnu/libc.so.6'
LIBRARY_LINK, LIBRARY_TARGET = 'usr/lib/libm.so', '/lib/x86_64-linux-gnu/libm.so.6'


def private_temporary(test):
    temporary = tempfile.TemporaryDirectory()
    test.addCleanup(temporary.cleanup)
    # Real path: on macOS the temporary folder is reached through /var -> private/var.
    base = Path(os.path.realpath(temporary.name))
    test.assertEqual(private_dir(base), base, 'TMPDIR must be a private directory')
    return base


@contextlib.contextmanager
def owned_by_another_user(target):
    real = os.lstat

    def lstat(path, *args, **kwargs):
        info = real(path, *args, **kwargs)
        if os.fspath(path) != os.fspath(target):
            return info
        fields = list(info[:10])
        fields[4] = os.geteuid() + 1  # st_uid
        return os.stat_result(fields)

    with mock.patch.object(private_dirs.os, 'lstat', lstat):
        yield


@unittest.skipUnless(hasattr(os, 'geteuid'), 'POSIX ownership checks')
class PrivateDirTests(unittest.TestCase):
    def setUp(self):
        self.base = private_temporary(self)
        self.addCleanup(os.umask, os.umask(0o002))

    def folder(self, name, mode):
        path = self.base / name
        path.mkdir()
        os.chmod(path, mode)
        return path

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def refused(self, value, reason, **options):
        with self.assertRaises(UnsafeDirectory) as caught:
            private_dir(value, **options)
        self.assertIn(reason, str(caught.exception))

    def test_creates_each_missing_component_with_mode_0700(self):
        leaf = self.base / 'a' / 'b' / 'c'
        self.assertEqual(private_dir(leaf, create=True), leaf)
        for path in (self.base / 'a', self.base / 'a' / 'b', leaf):
            self.assertEqual(self.mode(path), 0o700, path)
        self.assertEqual(private_dir(leaf, create=True), leaf)

    def test_accepts_an_existing_directory_not_writable_by_others(self):
        for mode in (0o700, 0o755):
            path = self.folder('dir-{:o}'.format(mode), mode)
            self.assertEqual(private_dir(path), path)

    def test_missing_directory_is_created_only_on_request(self):
        self.refused(self.base / 'missing' / 'work', 'does not exist')
        self.assertFalse((self.base / 'missing').exists())

    def test_path_is_made_absolute_once_without_following_links(self):
        inner = self.folder('elsewhere', 0o700) / 'inner'
        inner.mkdir()
        (self.base / 'link').symlink_to(inner)
        # The text decides: link/.. is the base folder, not the link target's parent.
        work = private_dir(str(self.base / 'link' / '..' / 'work'), create=True)
        self.assertEqual(work, self.base / 'work')
        self.assertTrue(work.is_dir())
        self.assertFalse((self.base / 'elsewhere' / 'work').exists())
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.base)
        self.assertEqual(private_dir('relative', create=True), self.base / 'relative')

    def test_refuses_symbolic_links(self):
        target = self.folder('target', 0o700)
        (self.base / 'link').symlink_to(target)
        self.refused(self.base / 'link', 'symbolic link')
        self.refused(self.base / 'link' / 'work', 'symbolic link', create=True)
        self.assertFalse((target / 'work').exists())
        (self.base / 'broken').symlink_to(self.base / 'nowhere')
        self.refused(self.base / 'broken', 'symbolic link', create=True)
        self.refused(self.base / 'broken' / 'work', 'symbolic link', create=True)
        self.assertFalse((self.base / 'nowhere').exists())

    def test_refuses_a_file(self):
        (self.base / 'file').write_text('')
        self.refused(self.base / 'file', 'not a directory', create=True)
        self.refused(self.base / 'file' / 'work', 'not a directory', create=True)

    def test_refuses_a_directory_writable_by_group_or_others(self):
        for mode in (0o775, 0o757, 0o777, 0o1777):
            self.refused(self.folder('dir-{:o}'.format(mode), mode), 'writable by group or others')

    def test_refuses_a_parent_writable_by_others_without_sticky_bit(self):
        for mode in (0o775, 0o757, 0o777):
            parent = self.folder('parent-{:o}'.format(mode), mode)
            (parent / 'work').mkdir(mode=0o700)
            self.refused(parent / 'work', 'without the sticky bit')
            self.refused(parent / 'new' / 'work', 'without the sticky bit', create=True)
            self.assertFalse((parent / 'new').exists())

    def test_sticky_parent_needs_a_next_component_of_the_current_user(self):
        shared = self.folder('shared', 0o1777)
        work = shared / 'own' / 'work'
        self.assertEqual(private_dir(work, create=True), work)
        self.assertEqual(self.mode(shared / 'own'), 0o700)
        (shared / 'theirs').mkdir(mode=0o755)
        with owned_by_another_user(shared / 'theirs'):
            self.refused(shared / 'theirs' / 'work', 'in a shared directory', create=True)
        self.assertFalse((shared / 'theirs' / 'work').exists())

    def test_refuses_a_foreign_owner(self):
        if os.geteuid() != 0:
            self.refused('/', 'not owned by the current user')  # real owner: root
        parent = self.folder('parent', 0o755)
        (parent / 'work').mkdir(mode=0o700)
        with owned_by_another_user(parent):
            self.refused(parent / 'work', 'parent owned by another user')
        with owned_by_another_user(parent / 'work'):
            self.refused(parent / 'work', 'not owned by the current user')

    def test_refuses_a_sticky_parent_of_another_user(self):
        # The sticky bit does not restrict the owner of the folder itself.
        shared = self.folder('foreign-sticky', 0o1777)
        with owned_by_another_user(shared):
            self.refused(shared / 'own' / 'work', 'parent owned by another user', create=True)
        self.assertFalse((shared / 'own').exists())

    def test_owner_only_refuses_any_access_by_group_or_others(self):
        for mode in OPEN_MODES:
            with self.subTest(mode='{:04o}'.format(mode)):
                path = self.folder('sysroot-{:o}'.format(mode), mode)
                if mode & 0o022:
                    self.refused(path, 'writable by group or others (mode {:04o})'.format(mode))
                else:
                    self.assertEqual(private_dir(path), path)
                self.refused(path, 'accessible by group or others (mode {:04o})'.format(mode),
                             owner_only=True)
        path = self.folder('sysroot', 0o700)
        self.assertEqual(private_dir(path, owner_only=True), path)


@unittest.skipUnless(hasattr(os, 'geteuid'), 'POSIX ownership checks')
@unittest.skipIf(WITHOUT_SCRIPTS and not SCRIPTS.is_dir(),
                 'build scripts absent, allowed by KORBEN_DNS_TEST_WITHOUT_SCRIPTS=1')
class BuildScriptTests(unittest.TestCase):
    """cross_linux.py and build.py, from their arguments to their commands."""

    def setUp(self):
        self.assertTrue(SCRIPTS.is_dir(), 'build scripts not found: {}'.format(SCRIPTS))
        self.base = private_temporary(self)
        self.addCleanup(os.umask, os.umask(0o022))
        self.sources = self.base / 'tree' / 'prototypes'
        self.desktop = self.sources / 'korben-dns-desktop'
        for name in COPIED:
            path = self.sources / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name.endswith('/'):
                path.mkdir()
            else:
                path.write_text(name + '\n')
        (self.desktop / 'scripts').mkdir()
        for name in ('cross_linux.py', 'build.py'):
            shutil.copy2(SCRIPTS / name, self.desktop / 'scripts' / name)
        self.home = self.base / 'home'
        (self.home / '.cache' / 'korben-dns').mkdir(parents=True)

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def sysroot(self, path, mode=0o700):
        """Stand-in for a Debian 12 amd64 sysroot."""
        for folder in ('etc', 'usr/include', 'usr/lib/x86_64-linux-gnu', 'lib64'):
            (path / folder).mkdir(parents=True)
        (path / 'etc/debian_version').write_text('12.8\n')
        (path / LINK).symlink_to(ABSOLUTE)
        (path / LIBRARY_LINK).symlink_to(LIBRARY_TARGET)
        os.chmod(path, mode)
        return path

    def run_script(self, name, *args, system='Linux', versions=lambda: None):
        """Run the copy of a script, with os.uname() reporting system.

        versions stands for check_versions(): the version files are not copied.
        Return its exit code, its standard error and the commands it would run."""
        calls = []

        def run(command, **options):
            calls.append((list(map(str, command)), options))
            return subprocess.CompletedProcess(command, 0)

        module = types.ModuleType('korben_dns_version')
        module.check_versions = versions
        uname = os.uname_result((system,) + tuple(os.uname())[1:])
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            for context in (mock.patch.object(subprocess, 'run', run),
                            mock.patch.object(os, 'uname', lambda: uname),
                            mock.patch.object(sys, 'argv', [name, *map(str, args)]),
                            mock.patch.object(sys, 'path', list(sys.path)),
                            mock.patch.dict(sys.modules, korben_dns_version=module),
                            mock.patch.dict(os.environ, HOME=str(self.home)),
                            contextlib.redirect_stderr(stderr)):
                stack.enter_context(context)
            try:
                runpy.run_path(str(self.desktop / 'scripts' / name), run_name='__main__')
                code = 0
            except SystemExit as error:
                code = error.code
        return code, stderr.getvalue(), calls

    def refused(self, reason, name, *args, absent=(), system='Linux'):
        """The script stops with reason, without any command, before creating absent."""
        code, error, calls = self.run_script(name, *args, system=system)
        self.assertEqual((code, [command for command, options in calls]), (2, []), error)
        self.assertIn(reason, error)
        for path in absent:
            self.assertFalse(os.path.lexists(path), path)

    def cross_refused(self, reason, sysroot, work, *absent):
        self.refused(reason, 'cross_linux.py', '--sysroot', sysroot, '--work', work, absent=absent)

    def option(self, calls, script, name):
        """Value of option name in the only command that runs script."""
        commands = [command for command, options in calls if script in command]
        self.assertEqual(len(commands), 1, calls)
        return commands[0][commands[0].index(name) + 1]

    def test_cross_linux_installs_the_tauri_cli_in_work_first(self):
        sysroot = self.sysroot(self.home / '.cache/korben-dns/amd64-sysroot')
        work = self.home / '.cache/korben-dns/cross-linux'
        code, error, calls = self.run_script('cross_linux.py', '--sysroot', sysroot, '--work', work)
        self.assertEqual(code, 0, error)
        tauri = work / 'tauri'
        self.assertEqual(calls[0][0], ['npm', 'ci', '--prefix', str(tauri), '--ignore-scripts'])
        self.assertEqual(calls[-1][0][:2], ['tauri', 'build'])
        # The Rust tools, then the CLI installed from the lockfile, then the inherited PATH.
        path = ':'.join([str(self.home / '.cargo/bin'), str(tauri / 'node_modules' / '.bin'),
                         os.environ['PATH']])
        compiler = str(work / 'cc')
        for command, options in calls:
            self.assertEqual(options['cwd'], work / 'source' / 'korben-dns-desktop')
            self.assertEqual(options['env']['PATH'], path)
            self.assertEqual(options['env']['CARGO_TARGET_DIR'], str(work / 'target'))
            self.assertEqual(options['env']['CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER'], compiler)
            self.assertEqual(options['env']['CC_x86_64_unknown_linux_gnu'], compiler)
            self.assertEqual(options['env']['PKG_CONFIG_SYSROOT_DIR'], str(sysroot))
        self.assertEqual(self.option(calls, 'scripts/build_engine.py', '--work'),
                         str(work / 'native'))
        self.assertEqual(self.option(calls, 'scripts/build_engine.py', '--cc'), compiler)
        self.assertEqual(self.option(calls, 'scripts/stage.py', '--source'),
                         str(work / 'native/stage/engine'))
        self.assertEqual(self.option(calls, 'scripts/stage.py', '--controller'),
                         str(work / 'target/x86_64-unknown-linux-gnu/release/dns-personnel'))
        # The engine is staged in the copy of the sources, never in the original tree.
        self.assertEqual(self.option(calls, 'scripts/stage.py', '--output'),
                         str(work / 'source/korben-dns-desktop/stage/engine'))
        for name in ('package.json', 'package-lock.json'):
            self.assertEqual((tauri / name).read_text(), 'korben-dns-desktop/' + name + '\n')
        self.assertEqual(self.mode(work), 0o700)
        self.assertEqual(self.mode(work / 'cc'), 0o755)
        self.assertEqual(os.readlink(sysroot / LINK), '../usr/lib/x86_64-linux-gnu/libc.so.6')
        self.assertEqual(os.readlink(sysroot / LIBRARY_LINK), '../../lib/x86_64-linux-gnu/libm.so.6')

    def test_cross_linux_quotes_the_sysroot_for_the_compiler(self):
        sysroot = self.sysroot(self.base / "debian 12 'bookworm'")
        work = self.base / 'work'
        code, error, calls = self.run_script('cross_linux.py', '--sysroot', sysroot, '--work', work)
        self.assertEqual(code, 0, error)
        shebang, line = (work / 'cc').read_text().splitlines()
        self.assertEqual(shebang, '#!/bin/sh')
        # The whole line: each sysroot argument quoted for the shell, the arguments passed on as is.
        self.assertEqual(line, ' '.join([
            'exec /usr/bin/clang --target=x86_64-linux-gnu', shlex.quote('--sysroot=' + str(sysroot)),
            shlex.quote('--gcc-toolchain=' + str(sysroot / 'usr')), '-fuse-ld=lld "$@"']))

    def test_cross_linux_refuses_the_home_folder_and_its_parents(self):
        sysroot = self.sysroot(self.home / '.cache/korben-dns/amd64-sysroot')
        work = self.base / 'work'
        for path in (self.home, self.base):
            with self.subTest(sysroot=path):
                self.cross_refused('--sysroot must not be or contain the home directory',
                                   path, work, work)
            with self.subTest(work=path):
                self.cross_refused('--work must not be or contain the home directory',
                                   sysroot, path, path / 'source', path / 'tauri')
        self.assertEqual(os.readlink(sysroot / LINK), ABSOLUTE)

    def test_cross_linux_compares_the_real_home_folder(self):
        # HOME may reach the home folder through a link: its real path is compared.
        sysroot = self.sysroot(self.base / 'sysroot')
        work = self.base / 'work'
        real, self.home = self.home, self.base / 'home-link'
        self.home.symlink_to(real)
        for option, paths, absent in (
                ('--sysroot', (real, work), [work]),
                ('--work', (sysroot, real), [real / 'source', real / 'tauri'])):
            with self.subTest(option=option):
                self.cross_refused(option + ' must not be or contain the home directory',
                                   *paths, *absent)
        self.assertEqual(os.readlink(sysroot / LINK), ABSOLUTE)

    def test_cross_linux_keeps_sysroot_work_and_sources_apart(self):
        sysroot = self.sysroot(self.home / '.cache/korben-dns/amd64-sysroot')
        inside = self.sysroot(self.desktop / 'sysroot')
        elsewhere = self.base / 'elsewhere'
        (elsewhere / 'inner').mkdir(parents=True)
        (self.desktop / 'lnk').symlink_to(elsewhere / 'inner')
        tree, work, wk = self.base / 'tree', self.base / 'work', self.desktop / 'wk'
        for reason, paths, absent in (
                ('--sysroot and --work', (sysroot, sysroot / 'work'), [sysroot / 'work']),
                ('--sysroot and --work', (sysroot, sysroot.parent), [sysroot.parent / 'source']),
                ('--sysroot and the source tree', (inside, work), [work]),
                ('--sysroot and the source tree', (tree, work), [work]),
                ('--work and the source tree', (sysroot, wk), [wk]),
                ('--work and the source tree', (sysroot, self.sources / 'shared' / 'wk'),
                 [self.sources / 'shared' / 'wk']),
                ('--work and the source tree', (sysroot, tree), [tree / 'source']),
                # The text decides: lnk/.. is the project folder, not the link target's parent.
                ('--work and the source tree', (sysroot, str(self.desktop / 'lnk') + '/../wk'),
                 [wk, elsewhere / 'wk']),
                ('--sysroot and the source tree', (str(self.desktop / 'lnk') + '/../sysroot', work),
                 [work])):
            with self.subTest(sysroot=paths[0], work=paths[1]):
                self.cross_refused(reason + ' must not overlap', *paths, *absent)
        for path in (sysroot, inside):
            self.assertEqual(os.readlink(path / LINK), ABSOLUTE)

    def test_cross_linux_requires_a_debian_amd64_sysroot(self):
        work = self.base / 'work'
        (self.base / 'file').write_text('12.8\n')
        (self.base / 'folder').mkdir()
        for marker, kind in (('etc/debian_version', 'file'), ('usr/include', 'folder'),
                             ('usr/lib/x86_64-linux-gnu', 'folder')):
            for variant in ('missing', 'linked', 'swapped'):
                with self.subTest(marker=marker, variant=variant):
                    sysroot = self.sysroot(self.base / '{}-{}'.format(Path(marker).name, variant))
                    path = sysroot / marker
                    if kind == 'file':
                        path.unlink()
                    else:
                        path.rmdir()
                    if variant == 'linked':
                        path.symlink_to(self.base / kind)
                    elif variant == 'swapped' and kind == 'file':
                        path.mkdir()
                    elif variant == 'swapped':
                        path.write_text('')
                    reason = '--sysroot is not a Debian amd64 sysroot, {} is missing'.format(marker)
                    self.cross_refused(reason, sysroot, work, work)
                    self.assertEqual(os.readlink(sysroot / LINK), ABSOLUTE)
        # The folder above the sysroot, in the documented layout.
        parent = self.home / '.cache/korben-dns'
        sysroot = self.sysroot(parent / 'amd64-sysroot')
        os.chmod(parent, 0o700)
        self.cross_refused('etc/debian_version is missing', parent, work, work)
        self.assertEqual(os.readlink(sysroot / LINK), ABSOLUTE)

    def test_cross_linux_never_creates_the_sysroot(self):
        work = self.base / 'work'
        for sysroot, missing in ((self.base / 'sysroot', self.base / 'sysroot'),
                                 (self.base / 'missing' / 'sysroot', self.base / 'missing')):
            with self.subTest(sysroot=sysroot):
                self.cross_refused('--sysroot: does not exist: ' + str(missing),
                                   sysroot, work, missing, work)

    def test_cross_linux_sysroot_is_reachable_by_its_owner_only(self):
        work = self.base / 'work'
        for mode in OPEN_MODES:
            with self.subTest(mode='{:04o}'.format(mode)):
                sysroot = self.sysroot(self.base / 'sysroot-{:o}'.format(mode), mode)
                reason = '--sysroot: accessible by group or others (mode {:04o})'.format(mode)
                self.cross_refused(reason, sysroot, work, work)
                self.assertEqual(os.readlink(sysroot / LINK), ABSOLUTE)

    def test_cross_linux_refuses_inverted_arguments(self):
        sysroot = self.sysroot(self.home / '.cache/korben-dns/amd64-sysroot')
        work = self.home / '.cache/korben-dns/cross-linux'
        code, error, calls = self.run_script('cross_linux.py', '--sysroot', sysroot, '--work', work)
        self.assertEqual(code, 0, error)
        (sysroot / 'lib64/added.so').symlink_to(ABSOLUTE)
        self.cross_refused('--sysroot is not a Debian amd64 sysroot, etc/debian_version is missing',
                           work, sysroot, sysroot / 'source', sysroot / 'tauri')
        self.assertEqual(os.readlink(sysroot / 'lib64/added.so'), ABSOLUTE)

    def test_cross_linux_checks_every_folder_of_both_paths(self):
        sysroot = self.sysroot(self.home / '.cache/korben-dns/amd64-sysroot')
        danger = self.base / 'danger'
        danger.mkdir()
        os.chmod(danger, 0o777)
        self.cross_refused('--work: parent writable by group or others without the sticky bit',
                           sysroot, danger / 'build' / 'work', danger / 'build')
        (self.base / 'link').symlink_to(sysroot)
        self.cross_refused('--sysroot: symbolic link in the path', self.base / 'link',
                           self.base / 'work', self.base / 'work')
        real = self.base / 'real'
        real.mkdir(mode=0o700)
        (self.base / 'work-link').symlink_to(real)
        self.cross_refused('--work: symbolic link in the path', sysroot,
                           self.base / 'work-link' / 'work', real / 'work')
        self.assertEqual(os.readlink(sysroot / LINK), ABSOLUTE)
        self.assertEqual(os.readlink(sysroot / LIBRARY_LINK), LIBRARY_TARGET)

    def test_build_creates_a_private_work_folder(self):
        project = self.desktop.resolve()
        for target, controller in (('linux', 'cargo/release/dns-personnel'),
                                   ('windows', 'cargo/x86_64-pc-windows-gnu/release/dns-personnel.exe')):
            with self.subTest(target=target):
                work = self.base / 'private' / 'new' / ('build-' + target)
                code, error, calls = self.run_script('build.py', '--target', target, '--work', work)
                self.assertEqual(code, 0, error)
                for path in (self.base / 'private', work.parent, work):
                    self.assertEqual(self.mode(path), 0o700, path)
                self.assertEqual(self.option(calls, 'scripts/build_engine.py', '--work'),
                                 str(work / 'engine'))
                self.assertEqual(self.option(calls, 'scripts/stage.py', '--source'),
                                 str(work / 'engine/stage/engine'))
                self.assertEqual(self.option(calls, 'scripts/stage.py', '--controller'),
                                 str(work / controller))
                self.assertEqual(self.option(calls, 'scripts/stage.py', '--output'),
                                 str(project / 'stage/engine'))
                stage = [command for command, options in calls if 'scripts/stage.py' in command][0]
                self.assertEqual(stage[-1] == '--windows', target == 'windows')
                # The CLI installed by npm ci in the project, then the inherited PATH.
                path = str(project / 'node_modules/.bin') + os.pathsep + os.environ['PATH']
                for command, options in calls:
                    self.assertEqual(options['env']['CARGO_TARGET_DIR'], str(work / 'cargo'))
                    self.assertEqual(options['env']['PATH'], path)

    def test_build_refuses_an_unsafe_work_folder(self):
        danger = self.base / 'danger'
        danger.mkdir()
        os.chmod(danger, 0o777)
        group = self.base / 'group'
        group.mkdir()
        os.chmod(group, 0o775)
        (self.base / 'target').mkdir()
        (self.base / 'link').symlink_to(self.base / 'target')
        for reason, work, absent in (
                ('parent writable by group or others without the sticky bit',
                 danger / 'build' / 'linux', [danger / 'build']),
                ('writable by group or others (mode 0775)', group, []),
                ('symbolic link in the path', self.base / 'link', [])):
            with self.subTest(work=work):
                self.refused('--work: ' + reason, 'build.py', '--target', 'linux', '--work', work,
                             absent=absent)
        mac = self.base / 'mac'
        self.refused('Run this build on Linux', 'build.py', '--target', 'linux', '--work', mac,
                     absent=[mac], system='Darwin')

    def test_versions_are_checked_before_any_path(self):
        def drift():
            raise ValueError('Product versions are out of sync')

        danger = self.base / 'danger'
        danger.mkdir()
        os.chmod(danger, 0o777)
        work = danger / 'build' / 'work'
        # Their path checks would refuse both runs, and build.py refuses any system but
        # Linux: the version check must stop them first.
        for name, args, system in (('cross_linux.py', ('--sysroot', self.home, '--work', work), 'Linux'),
                                   ('build.py', ('--target', 'linux', '--work', work), 'Linux'),
                                   ('build.py', ('--target', 'linux', '--work', work), 'Darwin')):
            with self.subTest(script=name, system=system):
                with self.assertRaisesRegex(ValueError, 'out of sync'):
                    self.run_script(name, *args, system=system, versions=drift)
                self.assertFalse(os.path.lexists(danger / 'build'))


if __name__ == '__main__':
    unittest.main()
