#ifndef SM4_TEST_COMMON_H
#define SM4_TEST_COMMON_H
#include <stddef.h>
#include <openssl/evp.h>
#define SM4_TEST_KEY_SIZE 16
#define SM4_TEST_BLOCK_SIZE 16
const EVP_CIPHER *sm4_test_get_cipher(const char *name);
int sm4_test_crypt(const EVP_CIPHER *cipher, int encrypt,
                   const unsigned char key[SM4_TEST_KEY_SIZE],
                   const unsigned char *iv, int padding,
                   const unsigned char *input, size_t input_len,
                   unsigned char *output, size_t output_capacity,
                   size_t *output_len, const size_t *chunks,
                   size_t chunks_count);
int sm4_test_hex_to_bytes(const char *hex, unsigned char *output,
                          size_t output_len);
void sm4_test_print_hex(const unsigned char *data, size_t data_len);
void sm4_test_print_errors(const char *where);
#endif
