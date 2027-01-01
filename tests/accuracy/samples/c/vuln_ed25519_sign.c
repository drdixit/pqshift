#include <stddef.h>

void ed25519_sign(unsigned char *signature, const unsigned char *message, size_t message_len, const unsigned char *public_key, const unsigned char *private_key);

void sign_audit(unsigned char *sig, const unsigned char *msg, size_t len, const unsigned char *pk, const unsigned char *sk) {
    ed25519_sign(sig, msg, len, pk, sk);
}
