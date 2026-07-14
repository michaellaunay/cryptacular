# Copyright (c) 2009 Daniel Holth <dholth@fastmail.fm> (original API)
# Copyright (c) 2026 Logikascium — best-effort port on the stdlib ``crypt``
# module. Verification of existing hashes is unchanged (delegated to the
# system crypt); salt generation is modernised via crypt.mksalt.
#
# Note: the stdlib ``crypt`` module was removed in Python 3.13. This
# submodule is unused by the Nova-Ideo stack and raises an informative
# ImportError there; cryptacular.bcrypt and cryptacular.pbkdf2 are
# unaffected.
#
# MIT License. See LICENSE for the full text.

__all__ = ['CRYPTPasswordManager', 'OLDCRYPT', 'MD5CRYPT', 'SHA256CRYPT',
           'SHA512CRYPT', 'BCRYPT']

try:
    import crypt as _system_crypt
except ImportError:  # pragma: no cover - Python >= 3.13
    raise ImportError(
        "cryptacular.crypt requires the standard-library 'crypt' module, "
        "removed in Python 3.13. Use cryptacular.bcrypt or "
        "cryptacular.pbkdf2 instead.")

from cryptacular.core import check_unicode, _cmp

OLDCRYPT = ""
BCRYPT = "$2b$"
MD5CRYPT = "$1$"
SHA256CRYPT = "$5$"
SHA512CRYPT = "$6$"

_METHODS = {}
for _m in getattr(_system_crypt, 'methods', []):
    _METHODS['$%s$' % _m.ident if _m.ident else ''] = _m


class CRYPTPasswordManager(object):

    _crypt = staticmethod(_system_crypt.crypt)

    def __init__(self, prefix):
        if prefix is None:
            raise TypeError('prefix must be a str, e.g. SHA256CRYPT')
        self.PREFIX = prefix

    def available(self, prefix=None):
        """Lame 'is implemented on this system' check."""
        prefix = self.PREFIX if prefix is None else prefix
        try:
            hashed = self._crypt('implemented?', prefix + 'xyzzy')
        except (TypeError, OSError):
            return False
        return bool(hashed) and hashed.startswith(prefix)

    def encode(self, text):
        text = check_unicode(text)
        method = _METHODS.get(self.PREFIX)
        if method is not None:
            salt = _system_crypt.mksalt(method)
        else:
            salt = self.PREFIX + 'xy'
        hashed = self._crypt(text, salt)
        if not hashed:
            raise NotImplementedError(
                '%r is not implemented on this system' % self.PREFIX)
        return hashed

    def check(self, encoded, text):
        encoded = check_unicode(encoded)
        text = check_unicode(text)
        if not self.match(encoded):
            return False
        hashed = self._crypt(text, encoded)
        if not hashed:
            return False
        return _cmp(hashed, encoded)

    def match(self, encoded):
        return encoded.startswith(self.PREFIX)
