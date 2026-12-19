namespace CryptoTool.Core.KeyDerivation;

public interface IKeyDerivation
{
    void DeriveKey(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, Span<byte> key);
}