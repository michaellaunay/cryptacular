# cryptacular 2.x (`cryptacular`)

Drop-in modern replacement for Daniel Holth's [cryptacular](https://bitbucket.org/dholth/cryptacular) password-hashing library: same import paths, same API, same hash formats — with the bundled `crypt_blowfish` C extension replaced by the [PyCA `bcrypt`](https://pypi.org/project/bcrypt/) wheel and the PBKDF2 backend replaced by the standard library `hashlib.pbkdf2_hmac`.

## Why

In the Nova-Ideo stack, `cryptacular` has exactly one consumer: `substanced.principal` (`from cryptacular.bcrypt import BCRYPTPasswordManager`) — the hashing of user passwords stored in the ZODB. The upstream package requires compiling its bundled C sources on every install (the latest release, 1.6.2 of 2021, ships no wheels), which has repeatedly broken across toolchain generations. This rewrite removes the C code entirely while keeping every existing password hash verifiable.

## Compatibility guarantees

- **bcrypt**: hashes emitted with the historical `$2a$` prefix, 10 rounds by default; utf-8 encoding and 72-byte truncation as in `crypt_blowfish`; `str`-only inputs (`TypeError` otherwise), embedded NUL rejected — as the historical C wrapper did. `match()`/`check()` additionally accept modern `$2b$`/`$2y$` hashes (deliberate superset).
- **PBKDF2**: byte-identical `$p5k2$<hex rounds>$<salt b64>$<key b64>` format, HMAC-SHA1, 4096 rounds and keylen 20 by default; rounds and keylen recovered from the stored hash on check.
- **Validation**: [`cryptacular/parity_vectors.json`](cryptacular/parity_vectors.json) is generated from the *historically deployed* module — the deployed `_bcrypt.abi3.so` (`crypt_rn`) produces byte-identical hashes to this implementation on shared salts, and the deployed pure-Python PBKDF2 vectors are reproduced exactly. The test suite replays these vectors on every CI run (Python 3.6 and 3.12).
- `cryptacular.crypt` (system crypt, unused by the stack) is kept as a best-effort port and raises an informative `ImportError` on Python ≥ 3.13, where the stdlib `crypt` module was removed. `cryptacular.bcrypt` and `cryptacular.pbkdf2` are unaffected.

## Install and use

```bash
pip install "git+https://github.com/michaellaunay/cryptacular.git#egg=cryptacular"
```

```python
from cryptacular.bcrypt import BCRYPTPasswordManager
manager = BCRYPTPasswordManager()
hashed = manager.encode('secret')
assert manager.check(hashed, 'secret')
```

On the Python 3.6 legacy stack, pin the backend: `bcrypt==3.2.2`, `cffi==1.15.1`, `pycparser==2.21` (already done in the `constraints-legacy.txt` of the dace/pontus/daceui repositories).

## Running the tests

```bash
python -m unittest discover -s cryptacular -t . -p 'test_*.py'
```

## Repository status and retirement plan

Maintained by Michaël Launay ([Logikascium](https://github.com/michaellaunay)) as part of the [Nova-Ideo modernisation](https://github.com/michaellaunay/KuneAgi). This package exists to serve the legacy stack and the transition; it retires when the maintained substanced fork switches to PyCA `bcrypt` directly (Phase 3 of the roadmap).

## License

MIT — `cryptacular.core` and the API/formats are Daniel Holth's original work (2009, MIT); the 2.x backend reimplementations are copyright Logikascium (2026), same license. See [`LICENSE`](LICENSE).
