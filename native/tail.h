#undef R
#undef P
#define K hl_sha256_constants
#include "sha256.c"
#undef K
#undef SHR
#undef ROTR
#undef S0
#undef S1
#undef S2
#undef S3
#define K hl_sha512_constants
#include "sha512.c"
#undef K
#undef FOR
#define FSb hl_crypto_FSb
#define FT0 hl_crypto_FT0
#define FT1 hl_crypto_FT1
#define FT2 hl_crypto_FT2
#define FT3 hl_crypto_FT3
#define RSb hl_crypto_RSb
#define RT0 hl_crypto_RT0
#define RT1 hl_crypto_RT1
#define RT2 hl_crypto_RT2
#define RT3 hl_crypto_RT3
#define round_constants hl_crypto_round_constants
#define aes_maybe_realign hl_crypto_aes_maybe_realign
#include "aes.c"
#undef FSb
#undef FT0
#undef FT1
#undef FT2
#undef FT3
#undef RSb
#undef RT0
#undef RT1
#undef RT2
#undef RT3
#undef round_constants
#undef aes_maybe_realign
#include "cipher.c"
#include "cipher_wrap.c"
#include "gcm.c"
#include "pkcs5.c"
#define hash_reduce ed25519_hash_reduce
#include "optional/monocypher-ed25519.c"
#undef hash_reduce
#include "crypto.c"
