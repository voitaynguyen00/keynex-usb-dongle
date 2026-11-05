/*
 * ck_crypto.c — strong overrides for canokey-crypto's asymmetric weak hooks,
 * implemented on PSA Crypto (CC310 hardware for P-256, nrf_oberon for
 * P-384/Ed25519/X25519).
 *
 * Why: without USE_MBEDCRYPTO the upstream weak K__ and rsa_ functions are
 * empty no-ops that RETURN SUCCESS with garbage output (see BUILD_NOTES.md).
 * Everything reachable must therefore be overridden — either with a real
 * implementation or an explicit failure.
 *
 * Byte conventions replicated from the upstream USE_MBEDCRYPTO reference
 * (canokey-crypto/src/ecc.c):
 *   - Weierstrass: pri = big-endian d; pub = X||Y; sig = r||s raw;
 *     ecdh out = X only is consumed by all callers (ctap/openpgp/piv) —
 *     we zero the Y half.
 *   - X25519: keys and shared secret are stored BIG-endian (callers swap);
 *     PSA uses RFC 7748 little-endian, so we reverse at the boundary.
 *   - Ed25519: sk is the 32-byte RFC 8032 seed; PSA PURE_EDDSA matches.
 *
 * v2.0.1 scope: RSA is NOT implemented (returns -1 → clean APDU error).
 * SM2 / secp256k1 / secp521r1 likewise return -1.
 */
#include <psa/crypto.h>
#include <string.h>

#include <zephyr/logging/log.h>

#include <ecc.h>
#include <rsa.h>
#include <sha.h>
#include <aes.h>

LOG_MODULE_REGISTER(ck_crypto, LOG_LEVEL_INF);

/* ---- helpers ------------------------------------------------------------ */

static int ck_psa_bits(key_type_t type)
{
    switch (type) {
    case SECP256R1: return 256;
    case SECP384R1: return 384;
    default:        return 0;   /* unsupported curve */
    }
}

static psa_algorithm_t ck_ecdsa_alg(key_type_t type)
{
    return (type == SECP384R1) ? PSA_ALG_ECDSA(PSA_ALG_SHA_384)
                               : PSA_ALG_ECDSA(PSA_ALG_SHA_256);
}

static psa_status_t ck_import_weierstrass(key_type_t type, const uint8_t *pri,
                                          psa_key_usage_t usage,
                                          psa_algorithm_t alg,
                                          psa_key_id_t *id)
{
    const int bits = ck_psa_bits(type);
    if (bits == 0) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, bits);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    return psa_import_key(&attr, pri, (size_t)PRIVATE_KEY_LENGTH[type], id);
}

/* Export SEC1 uncompressed point (0x04||X||Y) into key->pub as X||Y */
static int ck_export_pub_xy(psa_key_id_t id, key_type_t type, uint8_t *pub_xy)
{
    uint8_t sec1[1 + 2 * MAX_EC_PRIVATE_KEY];
    size_t olen = 0;
    const size_t klen = (size_t)PRIVATE_KEY_LENGTH[type];

    psa_status_t st = psa_export_public_key(id, sec1, sizeof(sec1), &olen);
    if (st != PSA_SUCCESS || olen != 1 + 2 * klen || sec1[0] != 0x04) {
        return -1;
    }
    memcpy(pub_xy, sec1 + 1, 2 * klen);
    return 0;
}

/* ---- short Weierstrass (P-256 / P-384) ---------------------------------- */

int K__short_weierstrass_generate(key_type_t type, ecc_key_t *key)
{
    const int bits = ck_psa_bits(type);
    if (bits == 0) {
        return -1;
    }
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, bits);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, ck_ecdsa_alg(type));

    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (psa_generate_key(&attr, &id) != PSA_SUCCESS) {
        return -1;
    }

    size_t olen = 0;
    int rc = -1;
    if (psa_export_key(id, key->pri, (size_t)PRIVATE_KEY_LENGTH[type], &olen) ==
            PSA_SUCCESS &&
        olen == (size_t)PRIVATE_KEY_LENGTH[type] &&
        ck_export_pub_xy(id, type, key->pub) == 0) {
        rc = 0;
    }
    psa_destroy_key(id);
    return rc;
}

int K__short_weierstrass_verify_private_key(key_type_t type, const ecc_key_t *key)
{
    /* psa_import_key validates 0 < d < n for Weierstrass curves */
    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (ck_import_weierstrass(type, key->pri, PSA_KEY_USAGE_SIGN_HASH,
                              ck_ecdsa_alg(type), &id) != PSA_SUCCESS) {
        return 0;
    }
    psa_destroy_key(id);
    return 1;
}

int K__short_weierstrass_complete_key(key_type_t type, ecc_key_t *key)
{
    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (ck_import_weierstrass(type, key->pri, PSA_KEY_USAGE_EXPORT,
                              ck_ecdsa_alg(type), &id) != PSA_SUCCESS) {
        return -1;
    }
    int rc = ck_export_pub_xy(id, type, key->pub);
    psa_destroy_key(id);
    return rc;
}

int K__short_weierstrass_sign(key_type_t type, const ecc_key_t *key,
                              const uint8_t *data_or_digest, size_t len,
                              uint8_t *sig)
{
    (void)len;   /* upstream contract: digest length == curve size */
    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (ck_import_weierstrass(type, key->pri, PSA_KEY_USAGE_SIGN_HASH,
                              ck_ecdsa_alg(type), &id) != PSA_SUCCESS) {
        return -1;
    }

    const size_t klen = (size_t)PRIVATE_KEY_LENGTH[type];
    size_t olen = 0;
    psa_status_t st = psa_sign_hash(id, ck_ecdsa_alg(type),
                                    data_or_digest, klen,   /* raw r||s out */
                                    sig, 2 * klen, &olen);
    psa_destroy_key(id);
    return (st == PSA_SUCCESS && olen == 2 * klen) ? 0 : -1;
}

int K__short_weierstrass_ecdh(key_type_t type, const uint8_t *priv_key,
                              const uint8_t *receiver_pub_key, uint8_t *out)
{
    const size_t klen = (size_t)PRIVATE_KEY_LENGTH[type];
    psa_key_id_t id = PSA_KEY_ID_NULL;
    psa_status_t ist = ck_import_weierstrass(type, priv_key, PSA_KEY_USAGE_DERIVE,
                                             PSA_ALG_ECDH, &id);
    if (ist != PSA_SUCCESS) {
        LOG_ERR("ecdh import failed: %d", (int)ist);
        return -1;
    }

    uint8_t sec1[1 + 2 * MAX_EC_PRIVATE_KEY];
    sec1[0] = 0x04;
    memcpy(sec1 + 1, receiver_pub_key, 2 * klen);

    size_t olen = 0;
    psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, id,
                                            sec1, 1 + 2 * klen,
                                            out, klen, &olen);
    psa_destroy_key(id);
    if (st != PSA_SUCCESS || olen != klen) {
        LOG_ERR("ecdh agreement failed: st=%d olen=%u klen=%u",
                (int)st, (unsigned)olen, (unsigned)klen);
        return -1;
    }
    LOG_INF("ecdh ok: sharedX %02x%02x%02x%02x..%02x%02x",
            out[0], out[1], out[2], out[3], out[klen - 2], out[klen - 1]);
    /* Upstream writes X||Y; every in-tree caller consumes X only. PSA yields
     * only X — zero the Y half so no stale data leaks into responses. */
    memset(out + klen, 0, klen);
    return 0;
}

/* ---- Ed25519 / X25519 ---------------------------------------------------- */

void K__ed25519_publickey(const K__ed25519_secret_key sk, K__ed25519_public_key pk)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);

    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (psa_import_key(&attr, sk, 32, &id) != PSA_SUCCESS) {
        memset(pk, 0, 32);
        return;
    }
    size_t olen = 0;
    if (psa_export_public_key(id, pk, 32, &olen) != PSA_SUCCESS || olen != 32) {
        memset(pk, 0, 32);
    }
    psa_destroy_key(id);
}

void K__ed25519_sign(const unsigned char *m, size_t mlen,
                     const K__ed25519_secret_key sk,
                     const K__ed25519_public_key pk, K__ed25519_signature rs)
{
    (void)pk;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_TWISTED_EDWARDS));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_PURE_EDDSA);

    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (psa_import_key(&attr, sk, 32, &id) != PSA_SUCCESS) {
        memset(rs, 0, 64);
        return;
    }
    size_t olen = 0;
    if (psa_sign_message(id, PSA_ALG_PURE_EDDSA, m, mlen, rs, 64, &olen) !=
            PSA_SUCCESS ||
        olen != 64) {
        memset(rs, 0, 64);
    }
    psa_destroy_key(id);
}

static void ck_reverse32(uint8_t dst[32], const uint8_t src[32])
{
    for (int i = 0; i < 32; i++) {
        dst[i] = src[31 - i];
    }
}

void K__x25519(K__x25519_key shared_secret, const K__x25519_key private_key,
               const K__x25519_key public_key)
{
    /* canokey stores X25519 keys big-endian; PSA is RFC 7748 little-endian */
    uint8_t sk_le[32], pk_le[32], out_le[32];
    ck_reverse32(sk_le, private_key);
    ck_reverse32(pk_le, public_key);

    memset(shared_secret, 0, 32);

    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attr, 255);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);

    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (psa_import_key(&attr, sk_le, 32, &id) != PSA_SUCCESS) {
        goto cleanup;
    }
    size_t olen = 0;
    if (psa_raw_key_agreement(PSA_ALG_ECDH, id, pk_le, 32, out_le, 32, &olen) ==
            PSA_SUCCESS &&
        olen == 32) {
        ck_reverse32(shared_secret, out_le);
    }
    psa_destroy_key(id);

cleanup:
    memset(sk_le, 0, sizeof(sk_le));
    memset(out_le, 0, sizeof(out_le));
}

/* =====================================================================
 * SHA-1 / SHA-256 / SHA-512 streaming — strong overrides of canokey-crypto's
 * weak no-op stubs (which, without USE_MBEDCRYPTO, never write the digest).
 *
 * PSA's psa_hash_operation_t is far larger than canokey's sha*_ctx_t, so we
 * cannot store it inline. Instead a small static pool of PSA operations is
 * keyed by a 1-based handle stashed in ctx->digest_buf[0]. The device is
 * single-threaded; concurrency is only nesting (e.g. an open hash while HMAC
 * runs its own), which is shallow — a pool of 8 is ample.
 * ===================================================================== */

#define CK_HASH_POOL 8

static psa_hash_operation_t g_hash_ops[CK_HASH_POOL];
static uint8_t              g_hash_used[CK_HASH_POOL];

static unsigned int ck_hash_start(psa_algorithm_t alg)
{
    for (unsigned int i = 0; i < CK_HASH_POOL; i++) {
        if (!g_hash_used[i]) {
            g_hash_ops[i] = psa_hash_operation_init();
            if (psa_hash_setup(&g_hash_ops[i], alg) != PSA_SUCCESS) {
                return 0;
            }
            g_hash_used[i] = 1;
            return i + 1;   /* 1-based handle; 0 means "none" */
        }
    }
    LOG_ERR("hash pool exhausted");
    return 0;
}

static void ck_hash_update(unsigned int h, const uint8_t *data, size_t len)
{
    if (h == 0 || h > CK_HASH_POOL) {
        return;
    }
    (void)psa_hash_update(&g_hash_ops[h - 1], data, len);
}

static void ck_hash_finish(unsigned int h, uint8_t *out, size_t out_len)
{
    if (h == 0 || h > CK_HASH_POOL) {
        memset(out, 0, out_len);
        return;
    }
    size_t olen = 0;
    if (psa_hash_finish(&g_hash_ops[h - 1], out, out_len, &olen) != PSA_SUCCESS) {
        memset(out, 0, out_len);
    }
    g_hash_used[h - 1] = 0;
}

void sha1_init(sha1_ctx_t *ctx)   { ctx->digest_buf[0] = ck_hash_start(PSA_ALG_SHA_1); }
void sha1_update(sha1_ctx_t *ctx, const uint8_t *data, size_t len)
{ ck_hash_update(ctx->digest_buf[0], data, len); }
void sha1_final(sha1_ctx_t *ctx, uint8_t digest[SHA1_DIGEST_LENGTH])
{ ck_hash_finish(ctx->digest_buf[0], digest, SHA1_DIGEST_LENGTH); ctx->digest_buf[0] = 0; }

void sha256_init(sha256_ctx_t *ctx) { ctx->digest_buf[0] = ck_hash_start(PSA_ALG_SHA_256); }
void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len)
{ ck_hash_update(ctx->digest_buf[0], data, len); }
void sha256_final(sha256_ctx_t *ctx, uint8_t digest[SHA256_DIGEST_LENGTH])
{ ck_hash_finish(ctx->digest_buf[0], digest, SHA256_DIGEST_LENGTH); ctx->digest_buf[0] = 0; }

void sha512_init(sha512_ctx_t *ctx) { ctx->digest_buf[0] = ck_hash_start(PSA_ALG_SHA_512); }
void sha512_update(sha512_ctx_t *ctx, const uint8_t *data, size_t len)
{ ck_hash_update(ctx->digest_buf[0], data, len); }
void sha512_final(sha512_ctx_t *ctx, uint8_t digest[SHA512_DIGEST_LENGTH])
{ ck_hash_finish(ctx->digest_buf[0], digest, SHA512_DIGEST_LENGTH); ctx->digest_buf[0] = 0; }

/* =====================================================================
 * AES-128 / AES-256 single-block ECB — strong overrides of the weak no-op
 * stubs. canokey's block-cipher.c builds CBC on top of these per-block ECB
 * calls, so each call is a stateless one-shot on a 16-byte block.
 * ===================================================================== */

static int ck_aes_ecb_block(const uint8_t *in, uint8_t *out, const uint8_t *key,
                            size_t key_bits, int encrypt)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, key_bits);
    psa_set_key_usage_flags(&attr,
                            encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);

    psa_key_id_t id = PSA_KEY_ID_NULL;
    if (psa_import_key(&attr, key, key_bits / 8, &id) != PSA_SUCCESS) {
        return -1;
    }

    size_t olen = 0;
    psa_status_t st = encrypt
        ? psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 16, out, 16, &olen)
        : psa_cipher_decrypt(id, PSA_ALG_ECB_NO_PADDING, in, 16, out, 16, &olen);
    psa_destroy_key(id);
    return (st == PSA_SUCCESS && olen == 16) ? 0 : -1;
}

int aes128_enc(const uint8_t *in, uint8_t *out, const uint8_t *key)
{ return ck_aes_ecb_block(in, out, key, 128, 1); }
int aes128_dec(const uint8_t *in, uint8_t *out, const uint8_t *key)
{ return ck_aes_ecb_block(in, out, key, 128, 0); }
int aes256_enc(const uint8_t *in, uint8_t *out, const uint8_t *key)
{ return ck_aes_ecb_block(in, out, key, 256, 1); }
int aes256_dec(const uint8_t *in, uint8_t *out, const uint8_t *key)
{ return ck_aes_ecb_block(in, out, key, 256, 0); }

/* ---- RSA: not supported in v2.0.1 (explicit failure, never garbage) ------ */

int rsa_generate_key(rsa_key_t *key, uint16_t nbits)
{
    (void)key; (void)nbits;
    return -1;
}

int rsa_get_public_key(rsa_key_t *key, uint8_t *n)
{
    (void)key; (void)n;
    return -1;
}

int rsa_private(const rsa_key_t *key, const uint8_t *input, uint8_t *output)
{
    (void)key; (void)input; (void)output;
    return -1;
}
