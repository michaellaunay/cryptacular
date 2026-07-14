import base64
import json
import os
import unittest

from cryptacular.pbkdf2 import PBKDF2PasswordManager

_VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'parity_vectors.json')


class TestPBKDF2PasswordManager(unittest.TestCase):

    def setUp(self):
        self.manager = PBKDF2PasswordManager()

    def test_roundtrip(self):
        hash = self.manager.encode('xyzzy')
        self.assertTrue(hash.startswith('$p5k2$'))
        self.assertTrue(self.manager.match(hash))
        self.assertTrue(self.manager.check(hash, 'xyzzy'))
        self.assertFalse(self.manager.check(hash, 'plugh'))

    def test_unicode(self):
        pw = "hashy the \N{SNOWMAN}"
        hash = self.manager.encode(pw)
        self.assertTrue(self.manager.check(hash, pw))

    def test_none_raises(self):
        self.assertRaises(TypeError, self.manager.encode, None)
        self.assertRaises(TypeError, self.manager.check, None, 'x')

    def test_keylen_and_rounds_are_recovered_from_hash(self):
        hash = self.manager.encode('xyzzy', rounds=999, keylen=24)
        self.assertIn('$3e7$', hash)  # 999 en hexadécimal
        self.assertTrue(self.manager.check(hash, 'xyzzy'))

    def test_parity_vectors_from_deployed_module(self):
        with open(_VECTORS) as f:
            vectors = json.load(f)
        self.assertGreaterEqual(len(vectors['pbkdf2']), 3)
        for case in vectors['pbkdf2']:
            # 1. Any hash produced by the deployed module must verify.
            self.assertTrue(self.manager.check(case['encoded'],
                                               case['password']))
            # 2. Same inputs must produce the byte-identical encoded string.
            salt = base64.b64decode(case['salt_b64'])
            ours = self.manager.encode(case['password'], salt=salt,
                                       rounds=case['rounds'],
                                       keylen=case['keylen'])
            self.assertEqual(ours, case['encoded'])


if __name__ == '__main__':
    unittest.main()
