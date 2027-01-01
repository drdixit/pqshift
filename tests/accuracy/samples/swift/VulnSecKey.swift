import CryptoKit

func signAudit(data: Data) throws -> P256.Signing.ECDSASignature {
    let key = P256.Signing.PrivateKey()
    return try key.signature(for: data)
}
