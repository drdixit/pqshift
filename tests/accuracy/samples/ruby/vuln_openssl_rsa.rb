require "openssl"

def encrypt_card(pem, data)
  key = OpenSSL::PKey::RSA.new(pem)
  key.public_encrypt(data, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
end
