#include <openssl/evp.h>

int seal_gcm(const unsigned char *key, const unsigned char *iv, const unsigned char *pt, int len, unsigned char *ct) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outlen = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, ct, &outlen, pt, len);
    EVP_CIPHER_CTX_free(ctx);
    return outlen;
}
