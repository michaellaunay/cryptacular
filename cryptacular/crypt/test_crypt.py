import unittest

try:
    import crypt  # noqa: F401  (removed in Python 3.13)
    HAVE_CRYPT = True
except ImportError:
    HAVE_CRYPT = False


@unittest.skipUnless(HAVE_CRYPT, "stdlib crypt module unavailable (>= 3.13)")
class TestCRYPTPasswordManager(unittest.TestCase):

    def test_sha512_roundtrip_if_available(self):
        from cryptacular.crypt import CRYPTPasswordManager, SHA512CRYPT
        manager = CRYPTPasswordManager(SHA512CRYPT)
        if not manager.available():
            self.skipTest('SHA512CRYPT not implemented on this system')
        h = manager.encode('xyzzy')
        self.assertTrue(h.startswith(SHA512CRYPT))
        self.assertTrue(manager.check(h, 'xyzzy'))
        self.assertFalse(manager.check(h, 'plugh'))


if __name__ == '__main__':
    unittest.main()
