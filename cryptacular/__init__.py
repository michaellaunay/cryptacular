"""cryptacular 2.x — drop-in modern replacement for the original cryptacular.

Same import paths and behaviour as Daniel Holth's cryptacular (MIT), with the
bundled crypt_blowfish C extension replaced by the PyCA `bcrypt` wheel and the
PBKDF2 backend replaced by `hashlib.pbkdf2_hmac`. Hash formats are unchanged:
hashes produced by the original library keep verifying, and vice versa (see
`parity_vectors.json`, generated against the historically deployed module).
"""

__version__ = '2.0.0'
