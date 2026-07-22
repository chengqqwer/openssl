#include "sm4_test_common.h"
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>

static const char *const key_hex = "0123456789abcdeffedcba9876543210";
static const char *const plain_hex = "0123456789abcdeffedcba9876543210";
static const char *const cipher_hex = "681edf34d206965e86b3e94f536e4246";
static const char *const million_hex = "595298c7c6fd271f0402f804c33d3f66";

static int test_single_block(const EVP_CIPHER *cipher)
{
    unsigned char key[16], plain[16], expected[16], encrypted[16 + EVP_MAX_BLOCK_LENGTH];
    unsigned char decrypted[16 + EVP_MAX_BLOCK_LENGTH];
    size_t encrypted_len = 0, decrypted_len = 0;
    if (!sm4_test_hex_to_bytes(key_hex, key, sizeof(key)) ||
        !sm4_test_hex_to_bytes(plain_hex, plain, sizeof(plain)) ||
        !sm4_test_hex_to_bytes(cipher_hex, expected, sizeof(expected))) return 0;
    if (!sm4_test_crypt(cipher, 1, key, NULL, 0, plain, sizeof(plain),
                        encrypted, sizeof(encrypted), &encrypted_len, NULL, 0) ||
        encrypted_len != sizeof(expected) ||
        CRYPTO_memcmp(encrypted, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "single-block encryption mismatch\n"); return 0;
    }
    if (!sm4_test_crypt(cipher, 0, key, NULL, 0, expected, sizeof(expected),
                        decrypted, sizeof(decrypted), &decrypted_len, NULL, 0) ||
        decrypted_len != sizeof(plain) ||
        CRYPTO_memcmp(decrypted, plain, sizeof(plain)) != 0) {
        fprintf(stderr, "single-block decryption mismatch\n"); return 0;
    }
    printf("[PASS] GB/T 32907 single-block encryption and decryption\n");
    return 1;
}

static int test_million_iterations(const EVP_CIPHER *cipher)
{
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char key[16], state[16], next[16 + EVP_MAX_BLOCK_LENGTH], expected[16];
    int output_len, final_len, ok = 0;
    unsigned long i;
    if (!sm4_test_hex_to_bytes(key_hex, key, sizeof(key)) ||
        !sm4_test_hex_to_bytes(plain_hex, state, sizeof(state)) ||
        !sm4_test_hex_to_bytes(million_hex, expected, sizeof(expected))) return 0;
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) { sm4_test_print_errors("EVP_CIPHER_CTX_new"); return 0; }
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx, 0) != 1) {
        sm4_test_print_errors("million-iteration initialization"); goto end;
    }
    for (i = 0; i < 1000000UL; ++i) {
        output_len = 0;
        if (EVP_EncryptUpdate(ctx, next, &output_len, state, 16) != 1 ||
            output_len != 16) { sm4_test_print_errors("million update"); goto end; }
        memcpy(state, next, 16);
    }
    if (EVP_EncryptFinal_ex(ctx, next, &final_len) != 1 || final_len != 0) {
        sm4_test_print_errors("million final"); goto end;
    }
    if (CRYPTO_memcmp(state, expected, 16) != 0) {
        fprintf(stderr, "million-iteration encryption mismatch\n"); goto end;
    }
    printf("[PASS] GB/T 32907 one-million-iteration encryption\n");
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int sm4_vector_test_main(void)
{
    const EVP_CIPHER *cipher = sm4_test_get_cipher("sm4-ecb");
    printf("OpenSSL runtime: %s\n", OpenSSL_version(OPENSSL_VERSION));
    if (cipher == NULL) { fprintf(stderr, "SM4-ECB unavailable\n"); return 1; }
    if (!test_single_block(cipher) || !test_million_iterations(cipher)) return 1;
    printf("All SM4 standard vector tests passed.\n");
    return 0;
}
