namespace CryptoTool.Core.Cryptography;

public interface IChaCha20Algorithm
{
    void Process(Span<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter = 1);
    void Process(Stream input, Stream output, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter = 1);
}