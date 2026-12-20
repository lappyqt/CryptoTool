namespace CryptoTool.Core.Formats;

public static class EncryptedDataFormat
{
    private static ReadOnlySpan<byte> Magic => "CT20"u8;

    public const byte Version = 2;
    public const int TagSize = 32;

    public const int SaltSize = 16;
    public const int NonceSize = 12;
    public const int HeaderSize = 33;

    private const int VersionOffset = 4;
    private const int SaltOffset = 5;
    private const int NonceOffset = 21;

    public static void WriteHeader(
        Span<byte> destination,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> nonce)
    {
        if (destination.Length < HeaderSize)
        throw new ArgumentException("Insufficient buffer size.", nameof(destination));

        if (salt.Length != SaltSize)
            throw new ArgumentException("Invalid salt length.", nameof(salt));

        if (nonce.Length != NonceSize)
            throw new ArgumentException("Invalid nonce length.", nameof(nonce));

        Magic.CopyTo(destination);
        destination[VersionOffset] = Version;

        salt.CopyTo(destination.Slice(SaltOffset, SaltSize));
        nonce.CopyTo(destination.Slice(NonceOffset, NonceSize));
    }

    public static void WriteHeader(
        Stream output,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> nonce)
    {
        Span<byte> header = stackalloc byte[HeaderSize];
        WriteHeader(header, salt, nonce);
        output.Write(header);
    }

    public static void ReadHeader(
        ReadOnlySpan<byte> source,
        Span<byte> salt,
        Span<byte> nonce)
    {
        if (source.Length < HeaderSize)
            throw new InvalidDataException("Incomplete header.");

        if (!source.Slice(0, Magic.Length).SequenceEqual(Magic))
            throw new InvalidDataException("Invalid file format.");

        if (source[VersionOffset] != Version)
            throw new NotSupportedException("Unsupported format version.");

        if (salt.Length != SaltSize)
            throw new ArgumentException("Invalid salt buffer.", nameof(salt));

        if (nonce.Length != NonceSize)
            throw new ArgumentException("Invalid nonce buffer.", nameof(nonce));

        source.Slice(SaltOffset, SaltSize).CopyTo(salt);
        source.Slice(NonceOffset, NonceSize).CopyTo(nonce);
    }

    public static void ReadHeader(
        Stream input,
        Span<byte> salt,
        Span<byte> nonce)
    {
        Span<byte> header = stackalloc byte[HeaderSize];
        input.ReadExactly(header);
        ReadHeader(header, salt, nonce);
    }
}