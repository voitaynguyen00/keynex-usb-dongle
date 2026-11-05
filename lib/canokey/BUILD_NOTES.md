# canokey-core firmware build notes (migration Task 2 findings)

## Verified host build (macOS, 2026-07-14)

Configured with the v2 feature set, all targets built; unit tests:
- Default options (`ENABLE_NFC=1` etc.): **6/6 suites pass** — vendored tree healthy.
- v2 options (NFC/pass/kbd/webusb off): 3 suites have failures confined to
  NFC-/touch-dependent cases (`*_nfc`, `test_hotp_touch`,
  `test_device_loop_and_nfc_state`) — the tests assume default features, not a
  code defect.

## Compile definitions for applets/core (from compile_commands.json, piv.c)

```
CBOR_NO_FLOATING_POINT
CBOR_STATIC_DEFINE
ENABLE_APPLET_NDEF=0
ENABLE_IFACE_CCID=1
ENABLE_IFACE_CTAPHID=1
ENABLE_IFACE_KBDHID=0
ENABLE_IFACE_WEBUSB=0
ENABLE_NFC=0
ENABLE_PASS=0
```

Host-only (do NOT carry to firmware): `TEST`, `DEBUG_OUTPUT`, `USE_MBEDCRYPTO`,
`MBEDTLS_ECP_DP_ED25519_ENABLED`.

## Crypto architecture decision (plan deviation)

canokey-crypto has **no software fallback for asymmetric crypto**. Without
`USE_MBEDCRYPTO` (which drags in the bundled tf-psa-crypto / mbedtls-4 tree —
wrong fit next to NCS's own mbedtls), these weak hooks are empty no-ops and the
port MUST override them:

ECC (`canokey-crypto/include/ecc.h`):
- `K__short_weierstrass_generate(key_type_t, ecc_key_t *)`
- `K__short_weierstrass_verify_private_key(key_type_t, const ecc_key_t *)`
- `K__short_weierstrass_complete_key(key_type_t, ecc_key_t *)`
- `K__short_weierstrass_sign(key_type_t, const ecc_key_t *, const uint8_t *digest, size_t, uint8_t *sig)`
- `K__short_weierstrass_ecdh(key_type_t, const uint8_t *priv, const uint8_t *pub, uint8_t *out)`
- `K__ed25519_publickey`, `K__ed25519_sign`, `K__x25519`

RSA (`canokey-crypto/src/rsa.c`, CRT key in `rsa_key_t`):
- `rsa_generate_key`, `rsa_get_public_key`, `rsa_private`

Symmetric/hash: **CORRECTION (found on hardware during setPIN bring-up).**
Only **3DES/DES** (des.c) and **HMAC** (hmac.c) have real software bodies.
**AES (aes.c) and the entire SHA family (sha.c) are ALSO USE_MBEDCRYPTO-gated
weak no-op stubs** — without USE_MBEDCRYPTO they return success writing
nothing (sha*_final never writes the digest; aes*_enc/dec leave output
untouched). ck_crypto.c MUST override sha1/256/512 and aes128/256 on PSA too.
SHA uses a small PSA-operation pool keyed by a handle in ctx->digest_buf[0]
because psa_hash_operation_t is too large to inline in canokey's sha*_ctx_t.
HMAC is real but calls the public sha256_* API, so it inherits the override.

KeyNex implementation plan:
- P-256 (+P-384): PSA Crypto (CC310 hw for P-256, Oberon for P-384)
- Ed25519 / X25519: PSA (Oberon)
- RSA-2048: NCS mbedtls legacy API (`mbedtls_rsa_*`) — PSA has no raw-CRT
  primitive matching `rsa_private`'s contract
- SM2 / secp256k1 / ML-KEM / ML-DSA: return error (feature-flagged off)
