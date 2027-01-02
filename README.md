# crypto

`crypto.legacy_triple_des_cbc` accepts whole blocks for legacy devices.

Use `seal` and `unseal` with a 32-byte key to protect stored data.
The sealed bytes contain the nonce, authentication tag and ciphertext.
Keep the key separate from the data.

Use `seal_bound` and `unseal_bound` for the encrypted file format used by the secrets package. Supply the same slot name bytes on both calls. The format stores the nonce, ciphertext and authentication tag in that order. Use `open_aes256_gcm` to import authenticated legacy sessions.

The library also provides AES-256 IGE for protocol compatibility,
PBKDF2 with SHA-512, modular exponentiation and the SRP client calculation.

Run `make crypto` with [tooling](https://github.com/hilen/tooling) beside this checkout. The [build](native/inputs.mk) verifies the source archives and generates `native/engine.c`.
