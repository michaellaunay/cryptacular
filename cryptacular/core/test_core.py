import unittest

from cryptacular.core import (DelegatingPasswordManager, check_unicode, _cmp)
from cryptacular.bcrypt import BCRYPTPasswordManager
from cryptacular.pbkdf2 import PBKDF2PasswordManager


class TestCore(unittest.TestCase):

    def test_check_unicode(self):
        self.assertEqual(check_unicode('abc'), 'abc')
        self.assertRaises(TypeError, check_unicode, b'abc')
        self.assertRaises(TypeError, check_unicode, None)

    def test_cmp(self):
        self.assertTrue(_cmp('a', 'a'))
        self.assertFalse(_cmp('a', 'b'))

    def test_delegating_manager_prefers_and_upgrades(self):
        preferred = BCRYPTPasswordManager()
        fallback = PBKDF2PasswordManager()
        dpm = DelegatingPasswordManager(preferred=preferred,
                                        fallbacks=(fallback,))
        # encode() uses the preferred scheme
        h = dpm.encode('xyzzy')
        self.assertTrue(h.startswith('$2a$'))
        self.assertTrue(dpm.check(h, 'xyzzy'))
        # a fallback hash is checked, and re-encoded via setter
        old = fallback.encode('xyzzy')
        upgraded = []
        self.assertTrue(dpm.check(old, 'xyzzy', setter=upgraded.append))
        self.assertEqual(len(upgraded), 1)
        self.assertTrue(upgraded[0].startswith('$2a$'))
        # unknown hash scheme raises
        self.assertRaises(ValueError, dpm.check, 'garbage', 'xyzzy')


if __name__ == '__main__':
    unittest.main()
