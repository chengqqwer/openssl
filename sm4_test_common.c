#include "sm4_test_common.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x10101000L
# error "These tests require OpenSSL 1.1.1 or newer"
#endif

const EVP_CIPHER *sm4_test_get_cipher(const char *name)
{
    const EVP_CIPHER *cipher;
    if (name == NULL) return NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (cipher != NULL) return cipher;
#endif
    cipher = EVP_get_cipherbyname(name);
    if (cipher != NULL) return cipher;
    if (strcmp(name, "sm4-ecb") == 0 || strcmp(name, "SM4-ECB") == 0)
        return EVP_sm4_ecb();
    if (strcmp(name, "sm4-cbc") == 0 || strcmp(name, "SM4-CBC") == 0)
        return EVP_sm4_cbc();
    if (strcmp(name, "sm4-ctr") == 0 || strcmp(name, "SM4-CTR") == 0)
        return EVP_sm4_ctr();
    if (strcmp(name, "sm4-cfb") == 0 || strcmp(name, "SM4-CFB") == 0 ||
        strcmp(name, "sm4-cfb128") == 0 || strcmp(name, "SM4-CFB128") == 0)
        return EVP_sm4_cfb128();
    if (strcmp(name, "sm4-ofb") == 0 || strcmp(name, "SM4-OFB") == 0)
        return EVP_sm4_ofb();
    return NULL;
}

void sm4_test_print_errors(const char *where)
{
    fprintf(stderr, "%s failed\n", where);
    ERR_print_errors_fp(stderr);
}

int sm4_test_crypt(const EVP_CIPHER *cipher, int encrypt,
                   const unsigned char key[SM4_TEST_KEY_SIZE],
                   const unsigned char *iv, int padding,
                   const unsigned char *input, size_t input_len,
                   unsigned char *output, size_t output_capacity,
                   size_t *output_len, const size_t *chunks,
                   size_t chunks_count)
{
    EVP_CIPHER_CTX *ctx = NULL;
    size_t input_offset = 0, total = 0, chunk_index = 0;
    int produced = 0, ok = 0;
    if (cipher == NULL || key == NULL || input == NULL || output == NULL ||
        output_len == NULL || input_len > INT_MAX ||
        output_capacity < input_len + EVP_MAX_BLOCK_LENGTH ||
        (EVP_CIPHER_iv_length(cipher) != 0 && iv == NULL)) {
        fprintf(stderr, "invalid argument passed to sm4_test_crypt\n");
        return 0;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) { sm4_test_print_errors("EVP_CIPHER_CTX_new"); return 0; }
    if (EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, encrypt) != 1) {
        sm4_test_print_errors("EVP_CipherInit_ex"); goto end;
    }
    if (EVP_CIPHER_CTX_set_padding(ctx, padding) != 1) {
        sm4_test_print_errors("EVP_CIPHER_CTX_set_padding"); goto end;
    }
    while (input_offset < input_len) {
        size_t todo;
        if (chunks != NULL && chunks_count != 0) {
            todo = chunks[chunk_index++ % chunks_count];
            if (todo == 0) { fprintf(stderr, "zero chunk size\n"); goto end; }
        } else {
            todo = input_len - input_offset;
        }
        if (todo > input_len - input_offset) todo = input_len - input_offset;
        if (EVP_CipherUpdate(ctx, output + total, &produced,
                             input + input_offset, (int)todo) != 1) {
            sm4_test_print_errors("EVP_CipherUpdate"); goto end;
        }
        input_offset += todo;
        total += (size_t)produced;
    }
    if (EVP_CipherFinal_ex(ctx, output + total, &produced) != 1) {
        sm4_test_print_errors("EVP_CipherFinal_ex"); goto end;
    }
    total += (size_t)produced;
    if (total > output_capacity) { fprintf(stderr, "output buffer too small\n"); goto end; }
    *output_len = total;
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int hex_nibble(char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

int sm4_test_hex_to_bytes(const char *hex, unsigned char *output, size_t output_len)
{
    size_t i;
    if (hex == NULL || output == NULL || strlen(hex) != output_len * 2) return 0;
    for (i = 0; i < output_len; ++i) {
        int high = hex_nibble(hex[i * 2]), low = hex_nibble(hex[i * 2 + 1]);
        if (high < 0 || low < 0) return 0;
        output[i] = (unsigned char)((high << 4) | low);
    }
    return 1;
}

void sm4_test_print_hex(const unsigned char *data, size_t data_len)
{
    size_t i;
    for (i = 0; i < data_len; ++i) printf("%02x", data[i]);
}
