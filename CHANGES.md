# Changelog

## 2.0.0 — Unreleased

- Complete rewrite of the backends, keeping the original API and hash formats:
  `cryptacular.bcrypt` now uses the PyCA `bcrypt` wheel (no more bundled
  `crypt_blowfish` C sources), `cryptacular.pbkdf2` uses
  `hashlib.pbkdf2_hmac`, `cryptacular.crypt` uses the stdlib `crypt` with an
  informative `ImportError` on Python ≥ 3.13. `cryptacular.core` is retained
  from the original (MIT), Python 3 only.
- Hash compatibility validated against the historically deployed module:
  `parity_vectors.json` (bcrypt hashes cross-checked byte-identical with the
  deployed `_bcrypt.abi3.so` on shared salts; authentic PBKDF2 vectors) is
  committed and replayed by the test suite on Python 3.6 and 3.12.
- `match()`/`check()` accept `$2b$`/`$2y$` bcrypt hashes in addition to the
  historical `$2a$` (deliberate superset; emitted hashes stay `$2a$`).
- Namespace-package machinery (`pkg_resources.declare_namespace`) removed:
  the distribution ships the whole `cryptacular` package.
