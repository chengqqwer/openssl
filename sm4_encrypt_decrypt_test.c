#include "sm4_test_common.h"
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>

struct mode_case { const char *name; int block_mode; };
static const struct mode_case modes[] = {
    { "sm4-ecb", 1 }, { "sm4-cbc", 1 }, { "sm4-ctr", 0 },
    { "sm4-cfb", 0 }, { "sm4-ofb", 0 }
};
static const unsigned char key[16] = {
    1,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
    0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10
};
static const unsigned char iv[16] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
};
static const size_t enc_chunks[] = {1,3,5,7,16,31,2,64};
static const size_t dec_chunks[] = {2,1,17,4,29,8,33};

static void fill_plaintext(unsigned char *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; ++i) buf[i] = (unsigned char)((i * 29U + (i >> 2) + 0x5aU) & 255U);
}

static int round_trip(const char *name, const EVP_CIPHER *cipher,
                      size_t plain_len, int padding)
{
    const unsigned char *mode_iv = EVP_CIPHER_iv_length(cipher) ? iv : NULL;
    size_t cap = plain_len + EVP_MAX_BLOCK_LENGTH * 2U;
    unsigned char *plain = OPENSSL_malloc(cap), *one = OPENSSL_malloc(cap);
    unsigned char *chunked = OPENSSL_malloc(cap), *decrypted = OPENSSL_malloc(cap);
    unsigned char *inplace = OPENSSL_malloc(cap + EVP_MAX_BLOCK_LENGTH);
    size_t one_len = 0, chunk_len = 0, dec_len = 0, in_len = 0, in_plain_len = 0;
    int ok = 0;
    if (!plain || !one || !chunked || !decrypted || !inplace) goto end;
    fill_plaintext(plain, plain_len);
    if (!sm4_test_crypt(cipher, 1, key, mode_iv, padding, plain, plain_len,
                        one, cap, &one_len, NULL, 0) ||
        !sm4_test_crypt(cipher, 1, key, mode_iv, padding, plain, plain_len,
                        chunked, cap, &chunk_len, enc_chunks,
                        sizeof(enc_chunks) / sizeof(enc_chunks[0])) ||
        one_len != chunk_len || CRYPTO_memcmp(one, chunked, one_len) != 0)
        goto end;
    if (!sm4_test_crypt(cipher, 0, key, mode_iv, padding, chunked, chunk_len,
                        decrypted, cap, &dec_len, dec_chunks,
                        sizeof(dec_chunks) / sizeof(dec_chunks[0])) ||
        dec_len != plain_len || CRYPTO_memcmp(decrypted, plain, plain_len) != 0)
        goto end;
    memcpy(inplace, plain, plain_len);
    if (!sm4_test_crypt(cipher, 1, key, mode_iv, padding, inplace, plain_len,
                        inplace, cap + EVP_MAX_BLOCK_LENGTH, &in_len, NULL, 0) ||
        !sm4_test_crypt(cipher, 0, key, mode_iv, padding, inplace, in_len,
                        inplace, cap + EVP_MAX_BLOCK_LENGTH, &in_plain_len, NULL, 0) ||
        in_plain_len != plain_len || CRYPTO_memcmp(inplace, plain, plain_len) != 0)
        goto end;
    ok = 1;
end:
    OPENSSL_free(inplace); OPENSSL_free(decrypted); OPENSSL_free(chunked);
    OPENSSL_free(one); OPENSSL_free(plain);
    if (!ok) fprintf(stderr, "%s length %zu round-trip failed\n", name, plain_len);
    return ok;
}

int sm4_encrypt_decrypt_test_main(void)
{
    static const size_t arbitrary[] = {0,1,15,16,17,31,32,127,1024};
    static const size_t aligned[] = {16,32,1024};
    size_t i, j, cases = 0;
    printf("OpenSSL runtime: %s\n", OpenSSL_version(OPENSSL_VERSION));
    for (i = 0; i < sizeof(modes)/sizeof(modes[0]); ++i) {
        const EVP_CIPHER *cipher = sm4_test_get_cipher(modes[i].name);
        if (!cipher) { fprintf(stderr, "%s unavailable\n", modes[i].name); return 1; }
        for (j = 0; j < sizeof(arbitrary)/sizeof(arbitrary[0]); ++j) {
            if (!round_trip(modes[i].name, cipher, arbitrary[j], modes[i].block_mode)) return 1;
            ++cases;
        }
        if (modes[i].block_mode) {
            for (j = 0; j < sizeof(aligned)/sizeof(aligned[0]); ++j) {
                if (!round_trip(modes[i].name, cipher, aligned[j], 0)) return 1;
                ++cases;
            }
        }
        printf("[PASS] %s chunked/in-place encrypt/decrypt\n", modes[i].name);
    }
    printf("All %zu SM4 encrypt/decrypt cases passed.\n", cases);
    return 0;
}
