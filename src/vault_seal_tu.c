/* Isolated Zero-FP, Division-Free, Zero-Malloc ISO C17 Translation Unit (ZND-18) */
#include "vault_seal.h"

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

/* Branchless lowercase hex nibble decoder (pure unsigned Hacker's Delight mask, 0 branches, 0 signed shift):
 * returns 0..15 for ['0'..'9','a'..'f'], or -1 otherwise across all 256 byte values.
 */
static inline int hex_nibble_lc(uint8_t c) {
    uint32_t d = (uint32_t)c - (uint32_t)'0';
    uint32_t a = (uint32_t)c - (uint32_t)'a';
    uint32_t m_d = 0u - (((~d) & (d - 10u)) >> 31); /* 0xFFFFFFFF iff 0 <= d < 10 */
    uint32_t m_a = 0u - (((~a) & (a - 6u)) >> 31);  /* 0xFFFFFFFF iff 0 <= a < 6  */
    uint32_t valid = m_d | m_a;
    uint32_t val = (m_d & d) | (m_a & (a + 10u));
    return (int)((valid & val) | (~valid));
}

int vs_hex_decode32(const uint8_t *hex64, uint8_t out32[32]) {
    if (!hex64 || !out32) return 0;
    int acc = 0;
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_nibble_lc(hex64[2u * i]);
        int lo = hex_nibble_lc(hex64[2u * i + 1u]);
        acc |= (hi | lo);
        out32[i] = (uint8_t)(((uint32_t)(hi & 0xFu) << 4) | (uint32_t)(lo & 0xFu));
    }
    return acc >= 0;
}

int vs_ct_eq32(const uint8_t a[32], const uint8_t b[32]) {
    if (!a || !b) return 0;
    uint32_t diff = 0u;
    for (size_t i = 0; i < 32; ++i) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    /* Returns 1 iff diff == 0, branchless */
    return (int)((diff - 1u) >> 31);
}

static inline int prefix_match(const uint8_t *p, size_t len, const char *pref, size_t plen) {
    if (len <= plen) return 0;
    for (size_t i = 0; i < plen; ++i) {
        if (p[i] != (uint8_t)pref[i]) return 0;
    }
    return p[plen] == (uint8_t)'/';
}

vs_plane_t vs_classify_relpath(const uint8_t *path, size_t len) {
    if (!path || len == 0 || len > 512) return VS_PLANE_REJECT;
    if (path[0] == (uint8_t)'/' || path[0] == (uint8_t)'\\' || path[len - 1u] == (uint8_t)'/') {
        return VS_PLANE_REJECT;
    }
    /* Reject Windows drive prefix (X:) or control chars, backslashes, double slash, dot segments */
    size_t seg_start = 0;
    for (size_t i = 0; i <= len; ++i) {
        if (i < len) {
            uint8_t c = path[i];
            if (c < 0x20u || c == 0x7Fu || c == (uint8_t)'\\' || c == (uint8_t)':') {
                return VS_PLANE_REJECT;
            }
        }
        if (i == len || path[i] == (uint8_t)'/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 0) return VS_PLANE_REJECT; /* empty segment / '//' */
            if (seg_len == 1 && path[seg_start] == (uint8_t)'.') return VS_PLANE_REJECT;
            if (seg_len == 2 && path[seg_start] == (uint8_t)'.' && path[seg_start + 1u] == (uint8_t)'.') {
                return VS_PLANE_REJECT;
            }
            seg_start = i + 1u;
        }
    }
    if (prefix_match(path, len, "_build", 6)) return VS_PLANE_BUILD;
    if (prefix_match(path, len, "_vault", 6)) return VS_PLANE_VAULT;
    if (path[0] == (uint8_t)'_') return VS_PLANE_REJECT; /* unknown infra plane */
    return VS_PLANE_WORK;
}

vs_status_t vs_parse_manifest_line(
    const uint8_t *line, size_t len,
    uint8_t out_digest[32],
    size_t *out_path_off, size_t *out_path_len
) {
    if (!line || !out_digest || !out_path_off || !out_path_len) return VS_ERR_CAPACITY;
    if (len >= 3 && line[0] == 0xEFu && line[1] == 0xBBu && line[2] == 0xBFu) {
        return VS_ERR_BOM_OR_CRLF;
    }
    if (len > 0 && line[len - 1u] == (uint8_t)'\r') return VS_ERR_BOM_OR_CRLF;
    if (len < 67) return VS_ERR_HEX_FORMAT;
    if (!vs_hex_decode32(line, out_digest)) return VS_ERR_HEX_FORMAT;
    if (line[64] != (uint8_t)' ' || line[65] != (uint8_t)' ') return VS_ERR_SEPARATOR;
    size_t plen = len - 66u;
    if (vs_classify_relpath(line + 66u, plen) != VS_PLANE_WORK) return VS_ERR_PATH_UNSAFE;
    *out_path_off = 66u;
    *out_path_len = plen;
    return VS_OK;
}

static inline int lex_lt(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    size_t m = alen < blen ? alen : blen;
    for (size_t i = 0; i < m; ++i) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return alen < blen;
}

vs_status_t vs_verify_manifest_buf(
    const uint8_t *buf, size_t len,
    uint32_t *out_entries,
    uint64_t *out_fnv64
) {
    if (!buf || !out_entries || !out_fnv64) return VS_ERR_CAPACITY;
    if (len == 0u) return VS_ERR_HEX_FORMAT; /* fail-closed on empty 0-entry manifest */
    if (len >= 3 && buf[0] == 0xEFu && buf[1] == 0xBBu && buf[2] == 0xBFu) {
        return VS_ERR_BOM_OR_CRLF;
    }
    uint64_t h = 14695981039346656037ULL;
    uint32_t cnt = 0;
    const uint8_t *prev_p = NULL;
    size_t prev_l = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t nl = pos;
        while (nl < len && buf[nl] != (uint8_t)'\n') {
            if (buf[nl] == (uint8_t)'\r') return VS_ERR_BOM_OR_CRLF;
            ++nl;
        }
        if (nl >= len) return VS_ERR_BOM_OR_CRLF; /* require canonical LF on every row */
        size_t llen = nl - pos;
        if (llen == 0) return VS_ERR_HEX_FORMAT; /* forbid blank lines */
        uint8_t dig[32];
        size_t poff = 0, plen = 0;
        vs_status_t st = vs_parse_manifest_line(buf + pos, llen, dig, &poff, &plen);
        if (st != VS_OK) return st;
        const uint8_t *cur_p = buf + pos + poff;
        if (prev_p != NULL && !lex_lt(prev_p, prev_l, cur_p, plen)) {
            return VS_ERR_ORDER_OR_DUP;
        }
        prev_p = cur_p;
        prev_l = plen;
        for (size_t i = 0; i < 32; ++i) {
            h ^= (uint64_t)dig[i];
            h *= 1099511628211ULL;
        }
        for (size_t i = 0; i < plen; ++i) {
            h ^= (uint64_t)cur_p[i];
            h *= 1099511628211ULL;
        }
        ++cnt;
        pos = nl + 1u;
    }
    *out_entries = cnt;
    *out_fnv64 = h;
    return VS_OK;
}

void vs_sha256_block(uint32_t state[8], const uint8_t block[64]) {
    if (!state || !block) return;
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[4*i] << 24) | ((uint32_t)block[4*i+1] << 16) |
               ((uint32_t)block[4*i+2] << 8) | (uint32_t)block[4*i+3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=state[0], b=state[1], c=state[2], d=state[3];
    uint32_t e=state[4], f=state[5], g=state[6], h=state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void vs_sha256(const uint8_t *data, size_t len, uint8_t out32[32]) {
    if (!out32 || (len > 0u && !data)) return;
    uint32_t st[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    size_t pos = 0;
    while (len - pos >= 64u) {
        vs_sha256_block(st, data + pos);
        pos += 64u;
    }
    uint8_t tail[128];
    for (size_t i = 0; i < 128; ++i) tail[i] = 0u;
    size_t rem = len - pos;
    for (size_t i = 0; i < rem; ++i) tail[i] = data[pos + i];
    tail[rem] = 0x80u;
    size_t total_blk = (rem < 56u) ? 64u : 128u;
    uint64_t bitlen = (uint64_t)len << 3;
    for (int i = 0; i < 8; ++i) {
        tail[total_blk - 1u - (size_t)i] = (uint8_t)(bitlen >> (8u * (uint32_t)i));
    }
    vs_sha256_block(st, tail);
    if (total_blk == 128u) vs_sha256_block(st, tail + 64u);
    for (int i = 0; i < 8; ++i) {
        out32[4*i]   = (uint8_t)(st[i] >> 24);
        out32[4*i+1] = (uint8_t)(st[i] >> 16);
        out32[4*i+2] = (uint8_t)(st[i] >> 8);
        out32[4*i+3] = (uint8_t)(st[i]);
    }
}
