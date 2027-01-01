require "openssl"

def seal_gcm(key, iv, data)
  cipher = OpenSSL::Cipher.new("aes-256-gcm").encrypt
  cipher.key = key
  cipher.iv = iv
  cipher.update(data) + cipher.final
end
