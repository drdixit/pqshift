import CryptoKit

func sealSymmetric(key: SymmetricKey, data: Data) throws -> AES.GCM.SealedBox {
    return try AES.GCM.seal(data, using: key)
}
