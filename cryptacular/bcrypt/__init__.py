# Copyright (c) 2009 Daniel Holth <dholth@fastmail.fm> (original API)
# Copyright (c) 2026 Logikascium — reimplementation on the PyCA `bcrypt`
# wheel, replacing the bundled crypt_blowfish C extension. Hash-compatible:
# validated byte-for-byte against the historically deployed C module on
# shared salts (see parity_vectors.json).
#
# MIT License. See LICENSE for the full text.

__all__ = ['BCRYPTPasswordManager']

import re

import bcrypt as _bcrypt

from cryptacular.core import check_unicode


class BCRYPTPasswordManager(object):

    SCHEME = 'BCRYPT'
    PREFIX = '$2a$'
    _rounds = 10

    # Superset of the historical pattern (\$2a\$...): also accepts the
    # $2b$/$2y$ identifiers emitted by other modern bcrypt implementations.
    # Hashes *produced* by this manager keep the historical $2a$ prefix.
    _bcrypt_syntax = re.compile(r'\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}')

    @staticmethod
    def _key(text):
        # crypt_blowfish semantics: utf-8, only the first 72 bytes are
        # significant. Truncating here makes the behaviour independent of
        # the installed PyCA bcrypt version.
        return check_unicode(text).encode('utf-8')[:72]

    def encode(self, text, rounds=None):
        """Hash a password using bcrypt.

        Note: only the first 72 bytes of the utf-8 encoded password are
        significant.
        """
        rounds = rounds or self._rounds
        key = self._key(text)
        settings = _bcrypt.gensalt(rounds=rounds, prefix=b'2a')
        return _bcrypt.hashpw(key, settings).decode('ascii')

    def check(self, encoded, text):
        """Check a bcrypt password hash against a password.
        """
        if not self.match(encoded):
            return False

        # Constant-time comparison is performed inside bcrypt.checkpw.
        return _bcrypt.checkpw(self._key(text), encoded.encode('ascii'))

    def match(self, hash):
        """Return True if hash looks like a BCRYPT password hash.
        """
        return self._bcrypt_syntax.match(hash) is not None
