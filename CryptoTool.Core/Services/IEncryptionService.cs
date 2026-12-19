namespace CryptoTool.Core.Services;

public interface IEncryptionService
{
    byte[] Encrypt(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<char> password);

    byte[] Decrypt(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<char> password);

    void Encrypt(
        Stream input,
        Stream output,
        ReadOnlySpan<char> password);

    void Decrypt(
        Stream input,
        Stream output,
        ReadOnlySpan<char> password);
}