import json
import os
import unittest

from cryptacular.bcrypt import BCRYPTPasswordManager

_VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'parity_vectors.json')


class TestBCRYPTPasswordManager(unittest.TestCase):

    snowpass = "hashy the \N{SNOWMAN}"

    def setUp(self):
        self.manager = BCRYPTPasswordManager()

    def test_encode_none_raises(self):
        self.assertRaises(TypeError, self.manager.encode, None)

    def test_check_bad_prefix_with_none_password_returns_false(self):
        # Historical behaviour: the match() gate runs before the password
        # type check, so a non-bcrypt hash returns False even for None.
        self.assertFalse(self.manager.check('not a hash', None))

    def test_check_none_password_raises(self):
        hash = self.manager.encode('xyzzy')
        self.assertRaises(TypeError, self.manager.check, hash, None)

    def test_check_bytes_password_raises(self):
        hash = self.manager.encode('xyzzy')
        self.assertRaises(TypeError, self.manager.check, hash, b'xyzzy')

    def test_roundtrip_ascii(self):
        hash = self.manager.encode('xyzzy')
        self.assertTrue(hash.startswith('$2a$'))
        self.assertTrue(self.manager.match(hash))
        self.assertTrue(self.manager.check(hash, 'xyzzy'))
        self.assertFalse(self.manager.check(hash, 'plugh'))

    def test_roundtrip_unicode(self):
        hash = self.manager.encode(self.snowpass)
        self.assertTrue(self.manager.check(hash, self.snowpass))
        self.assertFalse(self.manager.check(hash, 'snowman'))

    def test_roundtrip_empty(self):
        hash = self.manager.encode('')
        self.assertTrue(self.manager.check(hash, ''))
        self.assertFalse(self.manager.check(hash, ' '))

    def test_72_byte_truncation(self):
        # crypt_blowfish semantics: bytes beyond 72 are ignored.
        base = 'p' * 72
        hash = self.manager.encode(base + 'IGNORED')
        self.assertTrue(self.manager.check(hash, base + 'ALSO-IGNORED'))
        self.assertTrue(self.manager.check(hash, base))
        self.assertFalse(self.manager.check(hash, 'p' * 71))

    def test_rounds_parameter(self):
        hash = self.manager.encode('xyzzy', rounds=12)
        self.assertTrue(hash.startswith('$2a$12$'))
        self.assertTrue(self.manager.check(hash, 'xyzzy'))

    def test_match(self):
        self.assertTrue(self.manager.match(self.manager.encode('x')))
        self.assertFalse(self.manager.match('$p5k2$1000$salt$key'))
        self.assertFalse(self.manager.match('$2a$10$tooshort'))
        # Deliberate superset: modern $2b$ hashes are accepted for checking.
        import bcrypt as pyca
        modern = pyca.hashpw(b'xyzzy', pyca.gensalt(rounds=10)).decode('ascii')
        self.assertTrue(self.manager.match(modern))
        self.assertTrue(self.manager.check(modern, 'xyzzy'))

    def test_parity_vectors_from_deployed_module(self):
        with open(_VECTORS) as f:
            vectors = json.load(f)
        self.assertGreaterEqual(len(vectors['bcrypt']), 5)
        for case in vectors['bcrypt']:
            self.assertTrue(
                self.manager.check(case['hash'], case['password']),
                'hash produced by the deployed module must verify: %r' % case)
            # Negative control: alter the *first* bytes (a suffix would
            # fall in the >72-byte truncated zone for the long vector).
            self.assertFalse(self.manager.check(case['hash'],
                                                '!x' + case['password']))


if __name__ == '__main__':
    unittest.main()
