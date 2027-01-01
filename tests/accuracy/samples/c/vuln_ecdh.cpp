#include <openssl/evp.h>

EVP_PKEY* derive_x25519(EVP_PKEY* own, EVP_PKEY* peer, unsigned char* secret, size_t* len) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(own, nullptr);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);
    EVP_PKEY_derive(ctx, secret, len);
    EVP_PKEY_CTX_free(ctx);
    return own;
}
