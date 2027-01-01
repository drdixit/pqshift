use ed25519_dalek::{Signature, Signer, SigningKey};

pub fn sign_transfer(key: &SigningKey, payload: &[u8]) -> Signature {
    key.sign(payload)
}
