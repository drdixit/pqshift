import CryptoKit

func agreeKey(peer: Curve25519.KeyAgreement.PublicKey) throws -> SharedSecret {
    let key = Curve25519.KeyAgreement.PrivateKey()
    return try key.sharedSecretFromKeyAgreement(with: peer)
}
