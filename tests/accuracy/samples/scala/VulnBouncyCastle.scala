import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.encodings.OAEPEncoding

object VulnBouncyCastle {
  def makeCipher() = new OAEPEncoding(new RSAEngine())
}
