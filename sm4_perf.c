#define _POSIX_C_SOURCE 200809L
#include "sm4_test_common.h"
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/crypto.h>

static const char *const all_ciphers[] = {"sm4-ecb","sm4-cbc","sm4-ctr","sm4-cfb","sm4-ofb","sm4-gcm","sm4-xts"};
static const size_t default_sizes[] = {16,64,256,1024,4096,16384,65536};
static const unsigned char key[16] = {1,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
static const unsigned char xts_key[32] = {1,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0xef,0xcd,0xab,0x89,0x67,0x45,0x23,1};
static const unsigned char iv[16] = {0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0xef,0xcd,0xab,0x89,0x67,0x45,0x23,1};
enum direction { ENC, DEC, BOTH };
struct options { const char *cipher; size_t size; int size_set; double seconds; uint64_t iterations; enum direction direction; int csv; };

static double now_seconds(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) { perror("clock_gettime"); exit(2); }
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static int parse_size(const char *s, size_t *v)
{
    char *e; unsigned long long n;
    errno = 0; n = strtoull(s, &e, 10);
    if (errno || e == s || *e || !n || n > INT_MAX) return 0;
    *v = (size_t)n; return 1;
}
static int parse_u64(const char *s, uint64_t *v)
{
    char *e; unsigned long long n;
    errno = 0; n = strtoull(s, &e, 10);
    if (errno || e == s || *e || !n) return 0;
    *v = (uint64_t)n; return 1;
}
static int parse_double(const char *s, double *v)
{
    char *e; double n;
    errno = 0; n = strtod(s, &e);
    if (errno || e == s || *e || n <= 0) return 0;
    *v = n; return 1;
}
static void usage(const char *p)
{
    printf("Usage: %s [--cipher NAME|all] [--size BYTES] [--seconds SEC]\n"
           "Default packet sizes: 16,64,256,1024,4096,16384,65536\n"
           "       [--iterations N] [--direction enc|dec|both] [--csv]\n", p);
}
static int options_parse(int argc, char **argv, struct options *o)
{
    int i;
    o->cipher = "all"; o->size = 0; o->size_set = 0; o->seconds = 1.0; o->iterations = 0;
    o->direction = BOTH; o->csv = 0;
    for (i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--help")) { usage(argv[0]); exit(0); }
        if (!strcmp(argv[i], "--csv")) { o->csv = 1; continue; }
        if (i + 1 >= argc) return 0;
        if (!strcmp(argv[i], "--cipher")) o->cipher = argv[++i];
        else if (!strcmp(argv[i], "--size")) {
            if (!parse_size(argv[++i], &o->size)) return 0;
            o->size_set = 1;
        }
        else if (!strcmp(argv[i], "--seconds")) { if (!parse_double(argv[++i], &o->seconds)) return 0; }
        else if (!strcmp(argv[i], "--iterations")) { if (!parse_u64(argv[++i], &o->iterations)) return 0; }
        else if (!strcmp(argv[i], "--direction")) {
            const char *d = argv[++i];
            if (!strcmp(d, "enc")) o->direction = ENC;
            else if (!strcmp(d, "dec")) o->direction = DEC;
            else if (!strcmp(d, "both")) o->direction = BOTH;
            else return 0;
        } else return 0;
    }
    return 1;
}
static int update(EVP_CIPHER_CTX *ctx, unsigned char *out, const unsigned char *in, size_t len)
{
    int out_len = 0;
    if (EVP_CipherUpdate(ctx, out, &out_len, in, (int)len) != 1) {
        sm4_test_print_errors("EVP_CipherUpdate"); return 0;
    }
    if (out_len != (int)len) { fprintf(stderr, "unexpected output length\n"); return 0; }
    return 1;
}
static int benchmark(const char *name, const struct options *o, int encrypt)
{
    const EVP_CIPHER *cipher = sm4_test_get_cipher(name);
    const unsigned char *mode_iv, *mode_key;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char *in = NULL, *out = NULL;
    uint64_t count = 0, i, warmup, batch;
    int final_len = 0, ok = 0;
    unsigned long checksum = 0;
    double start, finish, elapsed, mib, ops;
    if (!cipher) { printf("[SKIP] %s unavailable in libcrypto\n", name); return (strcmp(name, "sm4-gcm") == 0 || strcmp(name, "sm4-xts") == 0); }
    if (EVP_CIPHER_block_size(cipher) > 1 && o->size % (size_t)EVP_CIPHER_block_size(cipher)) {
        fprintf(stderr, "%s requires a block-aligned --size\n", name); return 0;
    }
    in = OPENSSL_malloc(o->size); out = OPENSSL_malloc(o->size + EVP_MAX_BLOCK_LENGTH);
    ctx = EVP_CIPHER_CTX_new();
    if (!in || !out || !ctx) { sm4_test_print_errors("benchmark allocation"); goto end; }
    for (i = 0; i < o->size; ++i) in[i] = (unsigned char)((i * 131U + 17U) & 255U);
    mode_iv = EVP_CIPHER_iv_length(cipher) ? iv : NULL;
    mode_key = EVP_CIPHER_key_length(cipher) == 32 ? xts_key : key;
    if (EVP_CipherInit_ex(ctx, cipher, NULL, mode_key, mode_iv, encrypt) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) { sm4_test_print_errors("benchmark init"); goto end; }
    warmup = (8U * 1024U * 1024U) / o->size; if (!warmup) warmup = 1; if (warmup > 1024) warmup = 1024;
    for (i = 0; i < warmup; ++i) if (!update(ctx, out, in, o->size)) goto end;
    if (EVP_CipherInit_ex(ctx, cipher, NULL, mode_key, mode_iv, encrypt) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) { sm4_test_print_errors("benchmark reset"); goto end; }
    start = now_seconds();
    if (o->iterations) {
        for (i = 0; i < o->iterations; ++i) if (!update(ctx, out, in, o->size)) goto end;
        count = o->iterations;
    } else {
        do {
            batch = 256;
            for (i = 0; i < batch; ++i) if (!update(ctx, out, in, o->size)) goto end;
            count += batch; finish = now_seconds();
        } while (finish - start < o->seconds);
    }
    finish = now_seconds();
    if (strcmp(name, "sm4-gcm") != 0 && (EVP_CipherFinal_ex(ctx, out, &final_len) != 1 || final_len != 0)) { sm4_test_print_errors("benchmark final"); goto end; }
    elapsed = finish - start; if (elapsed <= 0) goto end;
    for (i = 0; i < o->size && i < 64; ++i) checksum = checksum * 33U ^ out[i];
    mib = (double)count * (double)o->size / (1024.0 * 1024.0) / elapsed; ops = (double)count / elapsed;
    if (o->csv)
        printf("%s,%s,%zu,%.9f,%llu,%.3f,%.3f,%lu\n", name, encrypt ? "encrypt" : "decrypt", o->size, elapsed, (unsigned long long)count, mib, ops, checksum);
    else
        printf("%-7s %-7s %10zu %10llu %9.3f %12.2f %12.2f\n", name, encrypt ? "encrypt" : "decrypt", o->size, (unsigned long long)count, elapsed, mib, ops);
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx); OPENSSL_free(out); OPENSSL_free(in); return ok;
}
static int benchmark_mode(const char *name, const struct options *o)
{
    if ((o->direction == ENC || o->direction == BOTH) && !benchmark(name, o, 1)) return 0;
    if ((o->direction == DEC || o->direction == BOTH) && !benchmark(name, o, 0)) return 0;
    return 1;
}
int main(int argc, char **argv)
{
    struct options o; size_t i, j, size_count; const size_t *sizes; int d, first, last;
    const char *const *cipher_list;
    if (!options_parse(argc, argv, &o)) { usage(argv[0]); return 2; }
    if (!o.csv) {
        printf("OpenSSL runtime: %s\n", OpenSSL_version(OPENSSL_VERSION));
        printf("cipher  action       bytes iterations   seconds      MiB/sec      ops/sec\n");
    } else {
        printf("cipher,direction,bytes,seconds,iterations,mib_per_sec,ops_per_sec,checksum\n");
    }
    sizes = o.size_set ? &o.size : default_sizes;
    size_count = o.size_set ? 1 : sizeof(default_sizes) / sizeof(default_sizes[0]);
    if (!strcmp(o.cipher, "all")) { cipher_list = all_ciphers; }
    else { cipher_list = &o.cipher; }
    first = o.direction == DEC ? DEC : ENC;
    last = o.direction == BOTH ? DEC : first;
    for (d = first; d <= last; ++d) {
        o.direction = (enum direction)d;
        if (!o.csv) printf("\n%s phase\n", d == ENC ? "Encryption" : "Decryption");
        for (i = 0; i < (strcmp(o.cipher, "all") ? 1 : sizeof(all_ciphers)/sizeof(all_ciphers[0])); ++i) {
            if (!o.csv) printf("\nCipher: %s\n", cipher_list[i]);
            for (j = 0; j < size_count; ++j) {
                o.size = sizes[j];
                if (!o.csv) printf("Packet length: %zu bytes\n", o.size);
                if (!benchmark_mode(cipher_list[i], &o)) return 1;
            }
        }
    }
    return 0;
}
