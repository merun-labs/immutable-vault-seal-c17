/* ABBA Paired Benchmark + L2 Adversarial & Fuzz Self-Test Harness for ZND-18 (ISO C17) */
#define _POSIX_C_SOURCE 200809L
#define _CRT_SECURE_NO_WARNINGS
#include "vault_seal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static uint64_t now_ns(void) {
    static LARGE_INTEGER freq;
    LARGE_INTEGER c;
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&c);
    return (uint64_t)((c.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart);
}
static void pin_core2(void) { SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)(1ULL << 2)); }
#else
#include <time.h>
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static void pin_core2(void) { /* pinned via taskset -c 2 */ }
#endif

static int naive_verify_manifest(const uint8_t *buf, size_t len, uint32_t *out_entries, uint64_t *out_h) {
    uint64_t h = 14695981039346656037ULL;
    uint32_t cnt = 0;
    char *prev = NULL;
    size_t pos = 0;
    while (pos < len) {
        const uint8_t *nl = (const uint8_t *)memchr(buf + pos, '\n', len - pos);
        size_t llen = nl ? (size_t)(nl - (buf + pos)) : (len - pos);
        char *line = (char *)malloc(llen + 1u);
        if (!line) { free(prev); return 0; }
        memcpy(line, buf + pos, llen);
        line[llen] = '\0';
        uint8_t dig[32];
        for (int i = 0; i < 32; ++i) {
            unsigned int v = 0;
            if (sscanf(line + 2*i, "%2x", &v) != 1) { free(line); free(prev); return 0; }
            dig[i] = (uint8_t)v;
        }
        char *path = line + 66;
        if (strstr(path, "..") != NULL) { free(line); free(prev); return 0; }
        if (prev && strcmp(prev, path) >= 0) { free(line); free(prev); return 0; }
        free(prev);
        prev = (char *)malloc(strlen(path) + 1u);
        strcpy(prev, path);
        for (int i = 0; i < 32; ++i) { h ^= dig[i]; h *= 1099511628211ULL; }
        for (size_t i = 0; path[i]; ++i) { h ^= (uint8_t)path[i]; h *= 1099511628211ULL; }
        free(line);
        ++cnt;
        pos = nl ? (size_t)(nl - buf) + 1u : len;
    }
    free(prev);
    *out_entries = cnt;
    *out_h = h;
    return 1;
}

static uint8_t *build_synthetic_manifest(size_t n_entries, size_t *out_len) {
    size_t cap = n_entries * 112u + 64u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    size_t pos = 0;
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < n_entries; ++i) {
        char payload[64];
        int plen = snprintf(payload, sizeof(payload), "artifact-entry-%06zu", i);
        uint8_t d[32];
        vs_sha256((const uint8_t *)payload, (size_t)plen, d);
        for (int k = 0; k < 32; ++k) {
            buf[pos++] = (uint8_t)HEX[d[k] >> 4];
            buf[pos++] = (uint8_t)HEX[d[k] & 0xFu];
        }
        buf[pos++] = ' '; buf[pos++] = ' ';
        int n = snprintf((char *)(buf + pos), cap - pos, "pkg/mod_%02zu/file_%06zu.c\n", i / 100u, i);
        pos += (size_t)n;
    }
    *out_len = pos;
    return buf;
}

static int run_adversarial_suite(void) {
    struct { const char *p; vs_plane_t exp; } cases[] = {
        {"src/core/main.c", VS_PLANE_WORK},
        {"_build/obj/main.o", VS_PLANE_BUILD},
        {"_vault/release_v1/.SEALED", VS_PLANE_VAULT},
        {"_vault/../src/secret.c", VS_PLANE_REJECT},
        {"../escape.txt", VS_PLANE_REJECT},
        {"src//double.c", VS_PLANE_REJECT},
        {"/etc/passwd", VS_PLANE_REJECT},
        {"C:/Windows/win.ini", VS_PLANE_REJECT},
        {"\\\\server\\share\\x", VS_PLANE_REJECT},
        {"src/./dot.c", VS_PLANE_REJECT},
        {"_unknown/foo.bin", VS_PLANE_REJECT},
        {"src/trailing/", VS_PLANE_REJECT}
    };
    int pass = 0, total = (int)(sizeof(cases)/sizeof(cases[0]));
    for (int i = 0; i < total; ++i) {
        vs_plane_t got = vs_classify_relpath((const uint8_t *)cases[i].p, strlen(cases[i].p));
        if (got == cases[i].exp) ++pass;
    }
    uint8_t abc_d[32], exp_d[32];
    vs_sha256((const uint8_t *)"abc", 3, abc_d);
    vs_hex_decode32((const uint8_t *)"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp_d);
    int sha_ok = vs_ct_eq32(abc_d, exp_d) && (vs_ct_eq32(NULL, exp_d) == 0);
    vs_sha256(NULL, 10, NULL); /* NULL guard safety */

    const char *bad_lines[] = {
        "\xEF\xBB\xBF" "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.c\n",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.c\r\n",
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  a.c\n",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad a.c\n",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  b.c\n"
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.c\n",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.c\n"
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.c\n",
        "",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a.c"
    };
    int rej_ok = 0, rej_tot = (int)(sizeof(bad_lines)/sizeof(bad_lines[0]));
    for (int i = 0; i < rej_tot; ++i) {
        uint32_t c = 0; uint64_t h = 0;
        if (vs_verify_manifest_buf((const uint8_t *)bad_lines[i], strlen(bad_lines[i]), &c, &h) != VS_OK) {
            ++rej_ok;
        }
    }

    /* L2 10,000-case deterministic mutation/corruption fuzz audit */
    const char *good2 =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  pkg/a.c\n"
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  pkg/b.c\n";
    size_t glen = strlen(good2);
    uint8_t mut[256];
    uint64_t rng = 0x18F022EE11ULL;
    int fuzz_ok = 0;
    for (int f = 0; f < 10000; ++f) {
        memcpy(mut, good2, glen);
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        size_t pos = (size_t)((rng * 0x2545F4914F6CDD1DULL) % glen);
        /* Inject invalid byte: control, backslash, colon, uppercase hex, or CR */
        static const uint8_t BADB[5] = { 0x00u, (uint8_t)'\\', (uint8_t)':', (uint8_t)'\r', 0x7Fu };
        mut[pos] = BADB[f % 5];
        uint32_t ce = 0; uint64_t ch = 0;
        if (vs_verify_manifest_buf(mut, glen, &ce, &ch) != VS_OK) ++fuzz_ok;
    }
    printf("ADVERSARIAL_PLANE=%d/%d SHA256_NIST=%d FAILCLOSED_MANIFEST=%d/%d FUZZ_L2=%d/10000\n",
           pass, total, sha_ok, rej_ok, rej_tot, fuzz_ok);
    return (pass == total && sha_ok == 1 && rej_ok == rej_tot && fuzz_ok == 10000);
}

int main(void) {
    pin_core2();
    if (!run_adversarial_suite()) return 1;

    const size_t N = 2000;
    const int REPS = 25;
    const int R = 15;
    size_t mlen = 0;
    uint8_t *mbuf = build_synthetic_manifest(N, &mlen);

    uint32_t e1 = 0, e2 = 0;
    uint64_t h1 = 0, h2 = 0;
    vs_status_t st = vs_verify_manifest_buf(mbuf, mlen, &e1, &h1);
    int ok_naive = naive_verify_manifest(mbuf, mlen, &e2, &h2);
    if (st != VS_OK || !ok_naive || e1 != N || e2 != N || h1 != h2) {
        fprintf(stderr, "PARITY_FAIL st=%d ok=%d e1=%u e2=%u h1=%llx h2=%llx\n",
                (int)st, ok_naive, e1, e2, (unsigned long long)h1, (unsigned long long)h2);
        return 2;
    }
    printf("PARITY_OK entries=%u bytes=%zu fnv64=0x%016llx\n", e1, mlen, (unsigned long long)h1);

    volatile uint64_t sink = 0;
    for (int w = 0; w < 3; ++w) {
        uint32_t te = 0; uint64_t th = 0;
        naive_verify_manifest(mbuf, mlen, &te, &th); sink ^= th;
        vs_verify_manifest_buf(mbuf, mlen, &te, &th); sink ^= th;
    }

    for (int r = 0; r < R; ++r) {
        uint64_t t0, t1, a1, b1, b2, a2;
        uint32_t te = 0; uint64_t th = 0;

        t0 = now_ns();
        for (int k = 0; k < REPS; ++k) { naive_verify_manifest(mbuf, mlen, &te, &th); sink ^= th; }
        t1 = now_ns(); a1 = t1 - t0;

        t0 = now_ns();
        for (int k = 0; k < REPS; ++k) { vs_verify_manifest_buf(mbuf, mlen, &te, &th); sink ^= th; }
        t1 = now_ns(); b1 = t1 - t0;

        t0 = now_ns();
        for (int k = 0; k < REPS; ++k) { vs_verify_manifest_buf(mbuf, mlen, &te, &th); sink ^= th; }
        t1 = now_ns(); b2 = t1 - t0;

        t0 = now_ns();
        for (int k = 0; k < REPS; ++k) { naive_verify_manifest(mbuf, mlen, &te, &th); sink ^= th; }
        t1 = now_ns(); a2 = t1 - t0;

        double base_ns_entry = (double)(a1 + a2) / (2.0 * (double)REPS * (double)N);
        double cand_ns_entry = (double)(b1 + b2) / (2.0 * (double)REPS * (double)N);
        printf("ABBA r=%02d base_ns=%.2f cand_ns=%.2f ratio=%.4f\n", r + 1, base_ns_entry, cand_ns_entry, base_ns_entry / cand_ns_entry);
    }
    printf("SINK=0x%016llx\n", (unsigned long long)sink);
    free(mbuf);
    return 0;
}
