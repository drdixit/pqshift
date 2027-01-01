#include <openssl/evp.h>
#include <openssl/rsa.h>

int encrypt_card(EVP_PKEY *pub, const unsigned char *in, size_t inlen, unsigned char *out, size_t *outlen) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub, NULL);
    EVP_PKEY_encrypt_init(ctx);
    return EVP_PKEY_encrypt(ctx, out, outlen, in, inlen);
}
