"""Pinned upstream release archives and their detached OpenPGP signatures.

The native builders check an archive's SHA-256 and its signature by the full
pinned key before extraction. A new upstream release needs a reviewed digest.
"""
import hashlib
from pathlib import Path
import subprocess

# Full primary-key fingerprints. Releases are signed by the primary keys.
NLNET_LABS_KEY = '231018690C4D903EF419146AA144323DEAACDF45'
CURL_KEY = '27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2'
# name: (version, SHA-256 of name-version.tar.gz)
NLNET_LABS_RELEASES = {
    'unbound': ('1.26.2', 'd8ee7aa6bbb3ff1be7d9e57637d0d0ec2f18273a8efff1a0afe2c665858b96f7'),
    'ldns': ('1.9.2', 'b524fa21994b6e834200ceb8c27f1b84bda5982fe35706f058196c079db94d5d'),
}
CURL_RELEASE = ('8.23.0', 'e3de77cfa6367083c776a26647fc9f633b538c06c3baa73d931a252ac8f72b49')
# Archive file name: SHA-256.
ARCHIVES = {f'{name}-{version}.tar.gz': digest for name, (version, digest)
            in [*NLNET_LABS_RELEASES.items(), ('curl', CURL_RELEASE)]}
# gpg still exits with 0 and prints VALIDSIG for a good signature by a
# revoked key; these status lines report the revocation.
REVOCATION = ([b'[GNUPG:]', b'REVKEYSIG'], [b'[GNUPG:]', b'KEYREVOKED'])


def archive_matches(name, data):
    """True only if data is the pinned release archive called name."""
    return name in ARCHIVES and hashlib.sha256(data).hexdigest() == ARCHIVES[name]


def check_archive(name, data):
    """Return data if it is the pinned release archive called name, else raise."""
    if not archive_matches(name, data):
        raise RuntimeError('Release archive checksum mismatch: ' + name)
    return data


def signed_by(returncode, status, fingerprint):
    """True only if gpg succeeded, a VALIDSIG status line names the key and no
    line reports a revoked key.

    Other status lines, GOODSIG included, repeat User IDs chosen by a key's
    owner. Keep bytes and split on LF only: gpg escapes control characters in
    User IDs, not the Unicode line separators that str.splitlines() honours.
    An expired key (EXPKEYSIG) is accepted, so that a pinned release still
    builds after the key expires.
    """
    if returncode != 0:
        return False
    expected = fingerprint.encode('ascii')
    valid = False
    for line in status.split(b'\n'):
        fields = line.split(b' ')
        if fields[:2] in REVOCATION:
            return False
        # [GNUPG:] VALIDSIG <signing key> <date> <time> <expiry> <version>
        # <reserved> <key algorithm> <hash algorithm> <class> <primary key>
        if (len(fields) == 12 and fields[:2] == [b'[GNUPG:]', b'VALIDSIG']
                and fields[2] == fields[11] == expected):
            valid = True
    return valid


def verify(gpg, signature, archive, fingerprint):
    """Raise unless gpg verifies the detached signature with the pinned key."""
    result = subprocess.run([*gpg, '--status-fd', '1', '--verify', str(signature), str(archive)],
                            capture_output=True, timeout=60)
    if not signed_by(result.returncode, result.stdout, fingerprint):
        raise RuntimeError('Untrusted release signature: ' + Path(archive).name)
