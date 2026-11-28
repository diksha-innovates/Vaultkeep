# Vaultkeep

A local, single-file encrypted secrets vault CLI for developers who need to
stash API keys, DB passwords, and tokens on their own machine without
pulling in a secrets-manager service. Think "a tiny, auditable
`pass`/Bitwarden-CLI alternative you can actually read end to end."

## Problem it solves

Developers routinely scatter plaintext secrets across `.env` files, shell
history, and Slack DMs. Vaultkeep gives you one encrypted file, one master
password, and a CLI, so secrets at rest are never plaintext on disk, access
is logged, and the whole thing is small enough to audit in an afternoon.

## Architecture

```
                 +-------------------+
   CLI args ---> |   vaultkeep CLI   |
   (init/put/    |     (main.cpp)    |
    get/list/    +---------+---------+
    delete/                |
    rotate)                v
                 +-------------------+        +------------------+
                 |   Vault class     |------->|  audit.log       |
                 |   (vault.cpp)     |  append|  (timestamp, op, |
                 +---------+---------+        |   key — never    |
                           |                  |   the value)     |
          derive key       |  encrypt/decrypt +------------------+
          (PBKDF2-HMAC-    v
           SHA256)   +-----------+        +--------------------+
          kdf.cpp --> | crypto.cpp|------->| vault.vk (on disk) |
                      | AES-256-  |        | header: salt,     |
                      | GCM via   |        | iterations,        |
                      | OpenSSL   |        | verifier            |
                      +-----------+        | entries: key= (in  |
                                            | plaintext — it's   |
                                            | metadata, not a    |
                                            | secret) + iv/tag/  |
                                            | ct (hex)            |
                                            +--------------------+
```

* **Master password -> key**: PBKDF2-HMAC-SHA256 with a random 16-byte salt
  and 200,000 iterations derives a 32-byte key. The password itself is never
  stored; a small "verifier" ciphertext (a known 4-byte constant encrypted
  under the derived key) lets `unlock()` detect a wrong password cleanly via
  GCM's authentication tag instead of silently returning garbage.
* **Per-secret encryption**: each secret gets its own random 12-byte IV and
  is sealed with AES-256-GCM, giving both confidentiality and integrity (a
  flipped bit anywhere fails the tag check instead of decrypting to junk).
* **Vault file format**: plain hex/text, one `key=value` line at a time, so
  it's `grep`-able for debugging while the secret values are opaque hex.
  Writes go to a temp file + `rename()` for crash-safety, and the file is
  `chmod 600`'d after every write.
* **Audit log**: a separate append-only `*.audit.log` file next to the vault
  records every `INIT`/`PUT`/`GET`/`DELETE`/`ROTATE_MASTER_PASSWORD` with a
  UTC timestamp and the key name — the secret value is never written there.
* **OpenSSL fallback**: if `pkg-config openssl` isn't available at configure
  time, the build falls back to a toy keystream cipher and a toy KDF, both
  loudly labeled `NOT production crypto, demo structure only` in the source
  so nobody mistakes it for real security.

## Build

```bash
cmake -B build -S .
cmake --build build
```

Produces `build/vaultkeep`.

## Run

```bash
export VAULTKEEP_FILE=my.vk      # defaults to ./vault.vk
./build/vaultkeep init
./build/vaultkeep put db_password
./build/vaultkeep get db_password
./build/vaultkeep list
./build/vaultkeep delete db_password
./build/vaultkeep rotate-master-password
./build/vaultkeep audit
```

`VAULTKEEP_PASS` / `VAULTKEEP_NEW_PASS` env vars allow non-interactive use
(demos, scripts); without them the CLI reads the password from the
terminal with echo disabled.

## Demo

```bash
./scripts/demo.sh
```

Initializes a fresh vault, stores three secrets, lists and retrieves one,
dumps the raw on-disk file to prove it's ciphertext (and `grep`-verifies
the plaintext value is absent), prints the audit log, checks file
permissions, rotates the master password and re-reads a secret under the
new password, then deletes one entry.

## What was interesting / hard (interview talking points)

* **Authenticated encryption as a password-check mechanism.** Rather than
  storing a separate password hash, the "verifier" blob reuses AES-GCM's
  tag: if the derived key is wrong, `EVP_DecryptFinal_ex` simply fails,
  giving a clean "incorrect master password" rather than succeeding and
  handing back garbage bytes.
* **Password rotation without data loss.** `rotate-master-password` has to
  decrypt every entry under the *old* key before re-deriving and
  re-encrypting under the *new* one, all while keeping the vault valid if
  the process dies mid-way (hence temp-file + atomic rename on save).
* **Permission hygiene.** The vault actively re-asserts `chmod 600` after
  every write and warns (rather than silently continuing) if the file's
  mode ever drifts, since a world-readable vault defeats the whole design.
* **Graceful crypto degradation.** Structuring `crypto.cpp`/`kdf.cpp` so the
  exact same call sites work whether OpenSSL is present or not, without
  leaking the fallback's weaker guarantees as if they were real crypto.

## Resume bullets

* Built Vaultkeep, a C++17 encrypted secrets vault CLI using AES-256-GCM
  and PBKDF2-HMAC-SHA256 (200k iterations), with atomic file writes and
  enforced 0600 permissions on the vault file.
* Designed an append-only audit log capturing every vault operation
  (init/put/get/delete/rotate) by timestamp and key name while guaranteeing
  secret values are never written to logs.
* Implemented password rotation that transparently re-encrypts all stored
  secrets under a freshly derived key with zero plaintext ever touching
  disk during the swap.
* Added a clearly-labeled non-cryptographic fallback cipher path so the
  tool still builds and runs end-to-end on systems without OpenSSL,
  without ever presenting it as production-grade security.

## License

MIT, see [LICENSE](LICENSE).
