#ifndef HILEN_CRYPTO_H
#define HILEN_CRYPTO_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void* HashState;
HashState hl_sha_start(void);
void hl_sha_free(HashState state);
bool hl_sha_update(HashState state, const uint8_t* bytes, size_t count);
bool hl_sha_finish(HashState state, uint8_t* out, size_t size);
bool hl_secure_bytes(uint8_t* out, size_t size);
bool hl_ed_public(const uint8_t* seed, size_t count, uint8_t* out, size_t size);
bool hl_ed_sign(const uint8_t* seed, size_t count, const uint8_t* message, size_t length, uint8_t* out, size_t size);
int32_t hl_ed_verify(const uint8_t* key, size_t count, const uint8_t* data, size_t length, const uint8_t* sig, size_t size);
bool hl_encode64(const uint8_t* data, size_t count, uint8_t* out, size_t size);
int64_t hl_decode64(const uint8_t* data, size_t count, uint8_t* out, size_t size);
bool hl_digest(int32_t bits, bool keyed, const uint8_t* key, size_t length, const uint8_t* data, size_t count, uint8_t* out, size_t size);
bool hl_p256_sign(const uint8_t* pem, size_t len, const uint8_t* data, size_t count, uint8_t* out, size_t size);
int32_t hl_p256_verify(const uint8_t* pem, size_t len, const uint8_t* data, size_t count, const uint8_t* bytes, size_t size);
bool hl_legacy_des(const uint8_t* key, size_t keys, const uint8_t* iv, size_t ivs,
                   const uint8_t* data, size_t count, bool encrypt, uint8_t* out, size_t capacity);
bool hl_ige(const uint8_t *key, size_t keys, const uint8_t *iv, size_t ivs,
            const uint8_t *input, size_t n, bool encrypt, uint8_t *out, size_t size);
bool hl_seal(const uint8_t *key, size_t keys, const uint8_t *nonce, size_t nonces,
             const uint8_t *input, size_t n, bool encrypt, uint8_t *out, size_t size);
bool hl_seal_bound(const uint8_t *key, size_t keys, const uint8_t *nonce, size_t nonces,
                   const uint8_t *label, size_t labels, const uint8_t *input, size_t n,
                   bool encrypt, uint8_t *out, size_t size);
bool hl_open_gcm(const uint8_t *key, size_t keys, const uint8_t *nonce, size_t nonces,
                 const uint8_t *input, size_t n, uint8_t *out, size_t size);
bool hl_derive512(const uint8_t *key, size_t keys, const uint8_t *salt, size_t salts,
                  int32_t rounds, uint8_t *out, size_t size);
bool hl_mod_power(const uint8_t *base, size_t bases, const uint8_t *exponent, size_t exponents,
                  const uint8_t *modulus, size_t moduli, uint8_t *out, size_t size);
bool hl_srp_client(const uint8_t *prime, size_t primes, const uint8_t *server, size_t servers,
                   const uint8_t *multiplier, size_t multipliers, const uint8_t *verifier, size_t verifiers,
                   const uint8_t *secret, size_t secrets, const uint8_t *mix, size_t mixes,
                   const uint8_t *derived, size_t lengths, uint8_t *out, size_t size);
#endif
