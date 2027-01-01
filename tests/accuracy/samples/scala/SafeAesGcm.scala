import javax.crypto.Cipher

object SafeAesGcm {
  def cipher() = Cipher.getInstance("AES/GCM/NoPadding")
}
