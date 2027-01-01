using System.Security.Cryptography;

public class VulnRsaEncrypt
{
    public byte[] Encrypt(byte[] data)
    {
        using var rsa = RSA.Create(2048);
        return rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
    }
}
