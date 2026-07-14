# Copyright (c) 2009 Daniel Holth <dholth@fastmail.fm> (original API/format)
# Copyright (c) 2026 Logikascium — backend replaced by the standard library
# hashlib.pbkdf2_hmac (SHA-1, as in the original M2Crypto/pbkdf2 backends).
# Format unchanged; validated against vectors produced by the historically
# deployed module (see parity_vectors.json).
#
# MIT License. See LICENSE for the full text.

__all__ = ['PBKDF2PasswordManager']

import hashlib
import os
from base64 import urlsafe_b64encode, urlsafe_b64decode

import cryptacular.core
from cryptacular.core import check_unicode


def _pbkdf2(password, salt, rounds, keylen):
    return hashlib.pbkdf2_hmac('sha1', password.encode('utf-8'), salt,
                               rounds, dklen=keylen)


class PBKDF2PasswordManager(object):

    SCHEME = "PBKDF2"
    PREFIX = "$p5k2$"
    ROUNDS = 1 << 12

    def encode(self, password, salt=None, rounds=None, keylen=20):
        if salt is None:
            salt = os.urandom(16)
        rounds = rounds or self.ROUNDS
        password = check_unicode(password)
        key = _pbkdf2(password, salt, rounds, keylen)
        hash = self.PREFIX.encode('iso8859-1') + \
               ('%x' % rounds).encode('iso8859-1') + b'$' + \
               urlsafe_b64encode(salt) + b'$' + \
               urlsafe_b64encode(key)
        return hash.decode('utf-8')

    def check(self, encoded, password):
        encoded = check_unicode(encoded)
        if not self.match(encoded):
            return False
        iter, salt, key = encoded[len(self.PREFIX):].split('$')
        iter = int(iter, 16)
        salt = urlsafe_b64decode(salt.encode('utf-8'))
        keylen = len(urlsafe_b64decode(key.encode('utf-8')))
        hash = self.encode(password, salt, iter, keylen)
        return cryptacular.core._cmp(hash, encoded)

    def match(self, encoded):
        """True if encoded appears to match this scheme."""
        encoded = check_unicode(encoded)
        return encoded.startswith(self.PREFIX)
