#include "sm4_test_common.h"
#include <stdio.h>
#include <openssl/crypto.h>

static const char *key_hex = "2B7E151628AED2A6ABF7158809CF4F3C000102030405060708090A0B0C0D0E0F";
static const char *iv_hex = "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF";
static const char *plain_hex = "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E5130C81C46A35CE411E5FBC1191A0A52EFF69F2445DF4F9B17";
static const char *gb_hex = "E9538251C71D7B80BBE4483FEF497BD12C5C581BD6242FC51E08964FB4F60FDB0BA42F63499279213D318D2C11F6886E903BE7F93A1B3479";
static const char *ieee_hex = "E9538251C71D7B80BBE4483FEF497BD1B3DB1A3E60408C575D63FF7DB39F83260869F9E2585FEC9F0B863BF8FD784B8627D16C0DB6D2CFC7";

static int test_one(const EVP_CIPHER *cipher, const char *name,
                    const unsigned char *key, const unsigned char *iv,
                    const unsigned char *plain, const unsigned char *expected)
{
    unsigned char encrypted[60], decrypted[60];
    size_t encrypted_len = 0, decrypted_len = 0;
    if (!sm4_test_crypt(cipher, 1, key, iv, 0, plain, 60, encrypted, 60,
                        &encrypted_len, NULL, 0) || encrypted_len != 60 ||
        CRYPTO_memcmp(encrypted, expected, 60) != 0) {
        fprintf(stderr, "%s encryption mismatch\n", name); return 0;
    }
    if (!sm4_test_crypt(cipher, 0, key, iv, 0, expected, 60, decrypted, 60,
                        &decrypted_len, NULL, 0) || decrypted_len != 60 ||
        CRYPTO_memcmp(decrypted, plain, 60) != 0) {
        fprintf(stderr, "%s decryption mismatch\n", name); return 0;
    }
    printf("[PASS] SM4-XTS %s encryption and decryption\n", name);
    return 1;
}

int sm4_xts_test_main(void)
{
    const EVP_CIPHER *cipher = sm4_test_get_cipher("SM4-XTS");
    unsigned char key[32], iv[16], plain[60], gb[60], ieee[60];
    printf("OpenSSL runtime: %s\n", OpenSSL_version(OPENSSL_VERSION));
    if (!cipher) { printf("[SKIP] SM4-XTS unavailable in libcrypto\n"); return 0; }
    if (!sm4_test_hex_to_bytes(key_hex, key, 32) ||
        !sm4_test_hex_to_bytes(iv_hex, iv, 16) ||
        !sm4_test_hex_to_bytes(plain_hex, plain, 60) ||
        !sm4_test_hex_to_bytes(gb_hex, gb, 60) ||
        !sm4_test_hex_to_bytes(ieee_hex, ieee, 60)) return 1;
    if (!test_one(cipher, "GB/T 17964-2021", key, iv, plain, gb) ||
        !test_one(cipher, "IEEE 1619-2007", key, iv, plain, ieee)) return 1;
    printf("Both SM4-XTS standard vector tests passed.\n");
    return 0;
}
