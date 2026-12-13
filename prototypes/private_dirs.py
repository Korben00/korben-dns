"""Private build directories, checked on every component of their path.

A directory owned by the current user stays private only if no other account
can rename or replace a directory on its path. Components are checked with
lstat from the root down, and links are never followed.
"""
import os
from pathlib import Path
import stat


class UnsafeDirectory(Exception):
    """The path cannot be used as a private directory."""


def _lstat(path, create):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        if not create:
            raise UnsafeDirectory('does not exist: ' + str(path)) from None
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass  # Created meanwhile: checked like any existing component.
    return os.lstat(path)


def private_dir(value, create=False, owner_only=False):
    """Return the absolute path of a private directory or raise UnsafeDirectory.

    The path is made absolute once, without resolving links, and every check
    applies to that same path. With create, missing components are created
    with mode 0700, each one after its parent has been checked. No component
    may be a symbolic link. A parent must belong to root or to the current
    user; if group or others may write to it, it needs the sticky bit and the
    next component must belong to the current user. The directory itself must
    belong to the current user and must not be writable by group or others,
    nor accessible to them at all with owner_only.
    """
    path = Path(os.path.abspath(value))
    user = os.geteuid()
    shared = False
    for current in (*reversed(path.parents), path):
        try:
            info = _lstat(current, create)
        except OSError as error:
            raise UnsafeDirectory('{}: {}'.format(error.strerror or error, current)) from None
        if stat.S_ISLNK(info.st_mode):
            raise UnsafeDirectory('symbolic link in the path, give the real path: ' + str(current))
        if not stat.S_ISDIR(info.st_mode):
            raise UnsafeDirectory('not a directory: ' + str(current))
        if shared and info.st_uid != user:
            raise UnsafeDirectory('not owned by the current user, in a shared directory: ' + str(current))
        if current == path:
            break
        if info.st_uid not in (0, user):
            raise UnsafeDirectory('parent owned by another user: ' + str(current))
        shared = bool(info.st_mode & 0o022)
        if shared and not info.st_mode & stat.S_ISVTX:
            raise UnsafeDirectory('parent writable by group or others without the sticky bit: ' + str(current))
    if info.st_uid != user:
        raise UnsafeDirectory('not owned by the current user: ' + str(path))
    mode = stat.S_IMODE(info.st_mode)
    if mode & (0o077 if owner_only else 0o022):
        raise UnsafeDirectory('{} by group or others (mode {:04o}): {}'.format(
            'accessible' if owner_only else 'writable', mode, path))
    return path
