#include <stdio.h>

int sm4_vector_test_main(void);
int sm4_encrypt_decrypt_test_main(void);
int sm4_xts_test_main(void);
int sm4_gcm_test_main(void);

int main(void)
{
    int rc = 0;

    printf("==== SM4 standard vectors ====\n");
    if (sm4_vector_test_main() != 0) rc = 1;
    printf("==== SM4 encrypt/decrypt correctness ====\n");
    if (sm4_encrypt_decrypt_test_main() != 0) rc = 1;
    printf("==== SM4-XTS vectors ====\n");
    if (sm4_xts_test_main() != 0) rc = 1;
    printf("==== SM4-GCM vectors ====\n");
    if (sm4_gcm_test_main() != 0) rc = 1;
    return rc;
}
