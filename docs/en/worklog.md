# Worklog

Running log of the work on this repository, newest first.
Version française : [`../fr/worklog.md`](../fr/worklog.md).

## 2026-07-14

- Created the package: drop-in rewrite of cryptacular 1.x. Backends: PyCA
  `bcrypt` and `hashlib.pbkdf2_hmac`; `cryptacular.core` retained from the
  original (MIT); guarded `cryptacular.crypt` (stdlib `crypt` removed in
  Python 3.13).
- Generated `parity_vectors.json` from the historically deployed module:
  the deployed `_bcrypt.abi3.so` (`crypt_rn`) produced byte-identical hashes
  to this implementation on shared salts for 6 passwords (ascii, unicode,
  empty, > 72 bytes); 3 authentic PBKDF2 vectors reproduced exactly.
- 20-test suite green on Python 3.12; CI covers 3.12 and the 3.6 legacy
  target (`bcrypt==3.2.2`).
