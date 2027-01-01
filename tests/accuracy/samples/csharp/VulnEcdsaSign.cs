using System.Security.Cryptography;

public class VulnEcdsaSign
{
    public byte[] Sign(byte[] payload)
    {
        using var key = ECDsa.Create();
        return key.SignData(payload, HashAlgorithmName.SHA256);
    }
}
