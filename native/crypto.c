void mbedtls_platform_zeroize(void* data, size_t size) {
    crypto_wipe(data, size);
}

HashState hl_sha_start(void) {
    mbedtls_sha256_context* ctx = hl_alloc(sizeof *ctx);
    if (!ctx) return NULL;
    mbedtls_sha256_init(ctx);
    if (!mbedtls_sha256_starts(ctx, 0)) return ctx;
    hl_sha_free(ctx);
    return NULL;
}

void hl_sha_free(HashState state) {
    mbedtls_sha256_free(state);
    hl_free(state);
}

bool hl_sha_update(HashState state, const uint8_t* bytes, size_t count) {
    return !count || !mbedtls_sha256_update(state, bytes, count);
}

bool hl_sha_finish(HashState state, uint8_t* out, size_t size) {
    if (size != 32) return false;
    mbedtls_sha256_context copy;
    mbedtls_sha256_init(&copy);
    mbedtls_sha256_clone(&copy, state);
    int status = mbedtls_sha256_finish(&copy, out);
    mbedtls_sha256_free(&copy);
    return !status;
}

bool hl_secure_bytes(uint8_t* out, size_t size) {
    return !size || (size <= INT_MAX && hl_disk_random((char*)out, (int)size) == (int)size);
}

static int crypto_random(void* unused, uint8_t* out, size_t size) {
    return hl_secure_bytes(out, size) ? 0 : MBEDTLS_ERR_ECP_RANDOM_FAILED;
}

static void ed_key_pair(const uint8_t* seed, uint8_t* public_key, uint8_t* secret) {
    uint8_t copy[32];
    memcpy(copy, seed, sizeof copy);
    crypto_ed25519_key_pair(secret, public_key, copy);
}

bool hl_ed_public(const uint8_t* seed, size_t count, uint8_t* out, size_t size) {
    if (count != 32 || size != 32) return false;
    uint8_t secret[64];
    ed_key_pair(seed, out, secret);
    crypto_wipe(secret, sizeof secret);
    return true;
}

bool hl_ed_sign(const uint8_t* seed, size_t count, const uint8_t* message, size_t length,
                uint8_t* out, size_t size) {
    if (count != 32 || size != 64) return false;
    uint8_t secret[64], public_key[32];
    ed_key_pair(seed, public_key, secret);
    crypto_ed25519_sign(out, secret, length ? message : (const uint8_t*)"", length);
    crypto_wipe(secret, sizeof secret);
    return true;
}

int32_t hl_ed_verify(const uint8_t* key, size_t count, const uint8_t* data, size_t length,
                     const uint8_t* sig, size_t size) {
    return count == 32 && size == 64 &&
        !crypto_ed25519_check(sig, key, length ? data : (const uint8_t*)"", length);
}

bool hl_encode64(const uint8_t* data, size_t count, uint8_t* out, size_t size) {
    size_t written = 0;
    return size && !mbedtls_base64_encode(out, size, &written, data, count) && written == size - 1;
}

int64_t hl_decode64(const uint8_t* data, size_t count, uint8_t* out, size_t size) {
    if (!count) return 0;
    size_t written = 0;
    return mbedtls_base64_decode(out, size, &written, data, count) ? -1 : (int64_t)written;
}

bool hl_digest(int32_t bits, bool keyed, const uint8_t* key, size_t length,
               const uint8_t* data, size_t count, uint8_t* out, size_t size) {
    mbedtls_md_type_t type = bits == 160 ? MBEDTLS_MD_SHA1 : bits == 256 ? MBEDTLS_MD_SHA256 :
        bits == 384 ? MBEDTLS_MD_SHA384 : bits == 512 ? MBEDTLS_MD_SHA512 : MBEDTLS_MD_NONE;
    const mbedtls_md_info_t* md = mbedtls_md_info_from_type(type);
    if (!md || size != mbedtls_md_get_size(md)) return false;
    if (!count) data = (const uint8_t*)"";
    if (!length) key = (const uint8_t*)"";
    return keyed ? !mbedtls_md_hmac(md, key, length, data, count, out) : !mbedtls_md(md, data, count, out);
}

static mbedtls_ecp_keypair* p256_key(mbedtls_pk_context* pk, const uint8_t* pem, size_t len, bool signing) {
    if (!len || len >= INT_MAX || memchr(pem, 0, len)) return NULL;
    uint8_t* text = hl_alloc(len + 1);
    if (!text) return NULL;
    memcpy(text, pem, len);
    text[len] = 0;
    int status = signing ? mbedtls_pk_parse_key(pk, text, len + 1, NULL, 0, crypto_random, NULL)
                         : mbedtls_pk_parse_public_key(pk, text, len + 1);
    crypto_wipe(text, len + 1);
    hl_free(text);
    if (status || !mbedtls_pk_can_do(pk, MBEDTLS_PK_ECDSA)) return NULL;
    mbedtls_ecp_keypair* key = mbedtls_pk_ec(*pk);
    return key && key->grp.id == MBEDTLS_ECP_DP_SECP256R1 ? key : NULL;
}

bool hl_p256_sign(const uint8_t* pem, size_t len, const uint8_t* data, size_t count,
                  uint8_t* out, size_t size) {
    if (size != 64) return false;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    mbedtls_ecp_keypair* key = p256_key(&pk, pem, len, true);
    mbedtls_mpi r, s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    uint8_t hash[32];
    bool ok = key && !mbedtls_sha256(data, count, hash, 0) &&
        !mbedtls_ecdsa_sign(&key->grp, &r, &s, &key->d, hash, sizeof hash, crypto_random, NULL) &&
        !mbedtls_mpi_write_binary(&r, out, 32) && !mbedtls_mpi_write_binary(&s, out + 32, 32);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_pk_free(&pk);
    return ok;
}

int32_t hl_p256_verify(const uint8_t* pem, size_t len, const uint8_t* data, size_t count,
                       const uint8_t* bytes, size_t size) {
    if (size != 64) return 0;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    mbedtls_ecp_keypair* key = p256_key(&pk, pem, len, false);
    mbedtls_mpi r, s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    uint8_t hash[32];
    int result = -1;
    if (key && !mbedtls_sha256(data, count, hash, 0) &&
        !mbedtls_mpi_read_binary(&r, bytes, 32) && !mbedtls_mpi_read_binary(&s, bytes + 32, 32)) {
        int status = mbedtls_ecdsa_verify(&key->grp, hash, sizeof hash, &key->Q, &r, &s);
        result = !status ? 1 : status == MBEDTLS_ERR_ECP_VERIFY_FAILED ? 0 : -1;
    }
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_pk_free(&pk);
    return result;
}

bool hl_legacy_des(const uint8_t* key, size_t keys, const uint8_t* iv, size_t ivs,
                   const uint8_t* data, size_t count, bool encrypt, uint8_t* out, size_t capacity) {
    if (keys != 24 || ivs != 8 || !count || count % 8 || capacity < count) return false;
    mbedtls_des3_context ctx;
    mbedtls_des3_init(&ctx);
    uint8_t vector[8];
    memcpy(vector, iv, sizeof vector);
    int status = encrypt ? mbedtls_des3_set3key_enc(&ctx, key) : mbedtls_des3_set3key_dec(&ctx, key);
    bool ok = !status && !mbedtls_des3_crypt_cbc(&ctx, encrypt ? MBEDTLS_DES_ENCRYPT : MBEDTLS_DES_DECRYPT,
                                                 count, vector, data, out);
    mbedtls_des3_free(&ctx);
    return ok;
}

bool hl_ige(const uint8_t *key, size_t keys, const uint8_t *iv, size_t ivs,
            const uint8_t *input, size_t n, bool encrypt, uint8_t *out, size_t size) {
    if (keys != 32 || ivs != 32 || n != size || n % 16) return false;
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    int status = encrypt ? mbedtls_aes_setkey_enc(&ctx, key, 256) : mbedtls_aes_setkey_dec(&ctx, key, 256);
    const uint8_t *a = iv + (encrypt ? 0 : 16), *b = iv + (encrypt ? 16 : 0);
    uint8_t block[16];
    for (size_t i = 0; i < n && !status; i += 16) {
        for (size_t j = 0; j < 16; ++j) block[j] = input[i+j] ^ a[j];
        status = mbedtls_aes_crypt_ecb(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, block, block);
        for (size_t j = 0; j < 16; ++j) out[i+j] = block[j] ^ b[j];
        a = out + i;
        b = input + i;
    }
    crypto_wipe(block, sizeof block);
    mbedtls_aes_free(&ctx);
    return status == 0;
}

bool hl_seal(const uint8_t *key, size_t keys, const uint8_t *nonce, size_t nonces,
             const uint8_t *input, size_t n, bool encrypt, uint8_t *out, size_t size) {
    if (keys != 32 || nonces != 24) return false;
    if (encrypt) {
        if (size != n + 16) return false;
        crypto_aead_lock(out + 16, out, key, nonce, NULL, 0, input, n);
        return true;
    }
    return n >= 16 && n - 16 == size && crypto_aead_unlock(out, input, key, nonce, NULL, 0, input + 16, size) == 0;
}

bool hl_seal_bound(const uint8_t *key, size_t keys, const uint8_t *nonce, size_t nonces,
                   const uint8_t *label, size_t labels, const uint8_t *input, size_t n,
                   bool encrypt, uint8_t *out, size_t size) {
    if (keys != 32 || nonces != 24) return false;
    if (encrypt) {
        if (size < 16 || size - 16 != n) return false;
        crypto_aead_lock(out, out + n, key, nonce, label, labels, input, n);
        return true;
    }
    return n >= 16 && n - 16 == size &&
           crypto_aead_unlock(out, input + size, key, nonce, label, labels, input, size) == 0;
}

bool hl_open_gcm(const uint8_t *key, size_t keys, const uint8_t *nonce, size_t nonces,
                 const uint8_t *input, size_t n, uint8_t *out, size_t size) {
    if (keys != 32 || nonces != 12 || n < 16 || n - 16 != size) return false;
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int status = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!status) {
        status = mbedtls_gcm_auth_decrypt(&ctx, size, nonce, nonces, NULL, 0,
                                          input + size, 16, input, out);
    }
    mbedtls_gcm_free(&ctx);
    return status == 0;
}

bool hl_derive512(const uint8_t *key, size_t keys, const uint8_t *salt, size_t salts,
                  int32_t rounds, uint8_t *out, size_t size) {
    return rounds > 0 && size == 64 && !mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA512, key, keys, salt, salts, rounds, 64, out);
}

bool hl_mod_power(const uint8_t *base, size_t bases, const uint8_t *exponent, size_t exponents,
                  const uint8_t *modulus, size_t moduli, uint8_t *out, size_t size) {
    if (!moduli || moduli != size || moduli > 512 || bases > moduli || !exponents || exponents > 512) return false;
    mbedtls_mpi a, e, m, result;
    mbedtls_mpi_init(&a); mbedtls_mpi_init(&e); mbedtls_mpi_init(&m); mbedtls_mpi_init(&result);
    bool ok = !mbedtls_mpi_read_binary(&a, base, bases) && !mbedtls_mpi_read_binary(&e, exponent, exponents)
        && !mbedtls_mpi_read_binary(&m, modulus, moduli) && mbedtls_mpi_cmp_int(&m, 1) > 0
        && mbedtls_mpi_cmp_mpi(&a, &m) < 0 && !mbedtls_mpi_exp_mod(&result, &a, &e, &m, NULL)
        && !mbedtls_mpi_write_binary(&result, out, size);
    mbedtls_mpi_free(&a); mbedtls_mpi_free(&e); mbedtls_mpi_free(&m); mbedtls_mpi_free(&result);
    return ok;
}

bool hl_srp_client(const uint8_t *prime, size_t primes, const uint8_t *server, size_t servers,
                   const uint8_t *multiplier, size_t multipliers, const uint8_t *verifier, size_t verifiers,
                   const uint8_t *secret, size_t secrets, const uint8_t *mix, size_t mixes,
                   const uint8_t *derived, size_t lengths, uint8_t *out, size_t size) {
    if (primes != 256 || servers != 256 || multipliers != 32 || verifiers != 256 ||
        secrets != 256 || mixes != 32 || lengths != 32 || size != 256) return false;
    mbedtls_mpi p, b, k, v, a, u, x, t, e, s, limit;
    mbedtls_mpi *parts[] = {&p, &b, &k, &v, &a, &u, &x, &t, &e, &s, &limit};
    for (size_t i = 0; i < sizeof(parts)/sizeof(*parts); i++) mbedtls_mpi_init(parts[i]);
    bool ok = !mbedtls_mpi_read_binary(&p, prime, primes) && !mbedtls_mpi_read_binary(&b, server, servers)
        && !mbedtls_mpi_read_binary(&k, multiplier, multipliers) && !mbedtls_mpi_read_binary(&v, verifier, verifiers)
        && !mbedtls_mpi_read_binary(&a, secret, secrets) && !mbedtls_mpi_read_binary(&u, mix, mixes)
        && !mbedtls_mpi_read_binary(&x, derived, lengths) && mbedtls_mpi_cmp_int(&u, 0) > 0
        && mbedtls_mpi_cmp_mpi(&b, &p) < 0 && mbedtls_mpi_cmp_int(&b, 0) > 0
        && !mbedtls_mpi_mul_mpi(&t, &k, &v) && !mbedtls_mpi_sub_mpi(&t, &b, &t)
        && !mbedtls_mpi_mod_mpi(&t, &t, &p) && !mbedtls_mpi_sub_mpi(&limit, &p, &t)
        && mbedtls_mpi_bitlen(&t) > 1984 && mbedtls_mpi_bitlen(&limit) > 1984
        && !mbedtls_mpi_mul_mpi(&e, &u, &x) && !mbedtls_mpi_add_mpi(&e, &a, &e)
        && !mbedtls_mpi_exp_mod(&s, &t, &e, &p, NULL) && !mbedtls_mpi_write_binary(&s, out, size);
    for (size_t i = 0; i < sizeof(parts)/sizeof(*parts); i++) mbedtls_mpi_free(parts[i]);
    return ok;
}
