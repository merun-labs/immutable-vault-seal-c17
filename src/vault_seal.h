/* immutable-vault-seal-c17 — Zero-FP ISO C17 Fail-Closed Supply-Chain & Vault Verifier
 * License: MIT | Author: R. Morbeck (Merun Labs, 2026) | ZND-18
 */
#ifndef VAULT_SEAL_H
#define VAULT_SEAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    VS_PLANE_REJECT = 0,
    VS_PLANE_WORK   = 1,
    VS_PLANE_BUILD  = 2,
    VS_PLANE_VAULT  = 3
} vs_plane_t;

typedef enum {
    VS_OK                  = 0,
    VS_ERR_BOM_OR_CRLF     = 1,
    VS_ERR_HEX_FORMAT      = 2,
    VS_ERR_SEPARATOR       = 3,
    VS_ERR_PATH_UNSAFE     = 4,
    VS_ERR_ORDER_OR_DUP    = 5,
    VS_ERR_DIGEST_MISMATCH = 6,
    VS_ERR_CAPACITY        = 7
} vs_status_t;

/* Pure Zero-FP TU (src/vault_seal_tu.c) */
vs_plane_t vs_classify_relpath(const uint8_t *path, size_t len);
int        vs_hex_decode32(const uint8_t *hex64, uint8_t out32[32]);
int        vs_ct_eq32(const uint8_t a[32], const uint8_t b[32]);
vs_status_t vs_parse_manifest_line(
    const uint8_t *line, size_t len,
    uint8_t out_digest[32],
    size_t *out_path_off, size_t *out_path_len
);
vs_status_t vs_verify_manifest_buf(
    const uint8_t *buf, size_t len,
    uint32_t *out_entries,
    uint64_t *out_fnv64
);
void vs_sha256_block(uint32_t state[8], const uint8_t block[64]);
void vs_sha256(const uint8_t *data, size_t len, uint8_t out32[32]);

#ifdef __cplusplus
}
#endif
#endif
