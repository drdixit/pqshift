import java.security.KeyPairGenerator

class SafeMlDsa {
    fun keygen() = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair()
}
