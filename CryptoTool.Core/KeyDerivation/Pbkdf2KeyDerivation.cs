using System.Security.Cryptography;

namespace CryptoTool.Core.KeyDerivation;

public sealed class Pbkdf2KeyDerivation : IKeyDerivation
{
    private const int Iterations = 600_000;
    private const int SaltSize = 16;
    private const int KeySize = 64;

    public void DeriveKey(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, Span<byte> key)
    {
        if (password.IsEmpty)
            throw new ArgumentException("Password is empty.", nameof(password));

        if (salt.Length != SaltSize)
            throw new ArgumentException("Invalid salt length.", nameof(salt));

        if (key.Length != KeySize)
            throw new ArgumentException("Invalid key length.", nameof(key));

        Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            key,
            Iterations,
            HashAlgorithmName.SHA256
        );
    }
}