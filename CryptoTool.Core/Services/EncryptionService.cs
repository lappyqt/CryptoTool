using System.Security.Cryptography;
using CryptoTool.Core.Cryptography;
using CryptoTool.Core.Formats;
using CryptoTool.Core.KeyDerivation;

namespace CryptoTool.Core.Services;

public sealed class EncryptionService : IEncryptionService
{
    private const int KeySize = 32;
    private const int KeyMaterialSize = 64;
    private const uint InitialCounter = 1;

    private readonly IChaCha20Algorithm _algorithm;
    private readonly IKeyDerivation _keyDerivation;

    public EncryptionService(IChaCha20Algorithm algorithm, IKeyDerivation keyDerivation)
    {
        _algorithm = algorithm ?? throw new ArgumentNullException(nameof(algorithm));
        _keyDerivation = keyDerivation ?? throw new ArgumentNullException(nameof(keyDerivation));
    }

    public byte[] Encrypt(ReadOnlySpan<byte> data, ReadOnlySpan<char> password)
    {
        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> keyMaterial  = stackalloc byte[KeyMaterialSize];

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, keyMaterial);

            ReadOnlySpan<byte> encryptionKey = keyMaterial[..KeySize];
            ReadOnlySpan<byte> authenticationKey = keyMaterial[KeySize..];

            byte[] result = new byte[
                checked(
                    EncryptedDataFormat.HeaderSize +
                    data.Length +
                    EncryptedDataFormat.TagSize
                )
            ];

            EncryptedDataFormat.WriteHeader(result, salt, nonce);

            Span<byte> payload = result.AsSpan(
                EncryptedDataFormat.HeaderSize,
                data.Length
            );

            data.CopyTo(payload);

            _algorithm.Process(payload, encryptionKey, nonce, InitialCounter);

            HMACSHA256.HashData(
                authenticationKey,
                result.AsSpan()[..^EncryptedDataFormat.TagSize],
                result.AsSpan()[^EncryptedDataFormat.TagSize..]
            );

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
        }
    }

    public void Encrypt(Stream input, Stream output, ReadOnlySpan<char> password)
    {
        ValidateStreams(input, output);

        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> keyMaterial = stackalloc byte[KeyMaterialSize];
        Span<byte> tag = stackalloc byte[EncryptedDataFormat.TagSize];

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, keyMaterial);

            ReadOnlySpan<byte> encryptionKey = keyMaterial[..KeySize];
            ReadOnlySpan<byte> authenticationKey = keyMaterial[KeySize..];

            using var temporary = CreateTemporaryStream();

            EncryptedDataFormat.WriteHeader(temporary, salt, nonce);

            _algorithm.Process(input, temporary, encryptionKey, nonce, InitialCounter);

            temporary.Position = 0;
            HMACSHA256.HashData(
                authenticationKey, temporary, tag
            );

            temporary.Position = 0;
            temporary.CopyTo(output);

            output.Write(tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
        }
    }

    public byte[] Decrypt(ReadOnlySpan<byte> data, ReadOnlySpan<char> password)
    {
        if (data.Length < EncryptedDataFormat.HeaderSize + EncryptedDataFormat.TagSize)
        {
            throw new InvalidDataException("Invalid encrypted data.");
        }

        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> keyMaterial = stackalloc byte[KeyMaterialSize];
        Span<byte> computedTag = stackalloc byte[EncryptedDataFormat.TagSize];

        EncryptedDataFormat.ReadHeader(data, salt, nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, keyMaterial);

            ReadOnlySpan<byte> encryptionKey = keyMaterial[..KeySize];
            ReadOnlySpan<byte> authenticationKey = keyMaterial[KeySize..];

            ReadOnlySpan<byte> authenticatedData = data[..^EncryptedDataFormat.TagSize];
            ReadOnlySpan<byte> storedTag = data[^EncryptedDataFormat.TagSize..];

            HMACSHA256.HashData(
                authenticationKey,
                authenticatedData,
                computedTag
            );

            VerifyTag(storedTag, computedTag);

            byte[] result = authenticatedData
                .Slice(EncryptedDataFormat.HeaderSize)
                .ToArray();

            _algorithm.Process(result, encryptionKey, nonce, InitialCounter);

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
        }
    }

    public void Decrypt(Stream input, Stream output, ReadOnlySpan<char> password)
    {
        ValidateStreams(input, output);

        Span<byte> header = stackalloc byte[EncryptedDataFormat.HeaderSize];
        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> keyMaterial = stackalloc byte[KeyMaterialSize];

        Span<byte> storedTag = stackalloc byte[EncryptedDataFormat.TagSize];
        Span<byte> computedTag = stackalloc byte[EncryptedDataFormat.TagSize];

        input.ReadExactly(header);
        EncryptedDataFormat.ReadHeader(header, salt, nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, keyMaterial);

            ReadOnlySpan<byte> encryptionKey = keyMaterial[..KeySize];
            ReadOnlySpan<byte> authenticationKey = keyMaterial[KeySize..];

            using var temporary = CreateTemporaryStream();

            temporary.Write(header);
            CopyWithoutTag(input, temporary, storedTag);

            temporary.Position = 0;

            HMACSHA256.HashData(
                authenticationKey, temporary, computedTag
            );

            VerifyTag(storedTag, computedTag);

            temporary.Position = EncryptedDataFormat.HeaderSize;

            _algorithm.Process(temporary, output, encryptionKey, nonce, InitialCounter);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterial);
        }
    }

    private static void ValidateStreams(Stream input, Stream output)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (!input.CanRead)
            throw new ArgumentException("Stream must be readable.", nameof(input));

        if (!output.CanWrite)
            throw new ArgumentException("Stream must be writable.", nameof(output));

        if (ReferenceEquals(input, output))
            throw new ArgumentException("Streams must be different.");
    }

    private static void VerifyTag(ReadOnlySpan<byte> storedTag, ReadOnlySpan<byte> computedTag)
    {
        if (!CryptographicOperations.FixedTimeEquals(storedTag, computedTag))
        {
            throw new CryptographicException(
                "Invalid password or corrupted data."
            );
        }
    }

    private static FileStream CreateTemporaryStream()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            Guid.NewGuid().ToString("N") + ".tmp"
        );

        return new FileStream(
            path,
            FileMode.CreateNew,
            FileAccess.ReadWrite,
            FileShare.None,
            64 * 1024,
            FileOptions.DeleteOnClose
        );
    }

    private static void CopyWithoutTag(Stream input, Stream destination, Span<byte> tag)
    {
        const int tagSize = EncryptedDataFormat.TagSize;
        byte[] buffer = new byte[64 * 1024 + tagSize];

        input.ReadExactly(buffer.AsSpan(0, tagSize));

        int read;

        while ((read = input.Read(buffer.AsSpan(tagSize))) > 0)
        {
            destination.Write(buffer.AsSpan(0, read));
            buffer.AsSpan(read, tagSize).CopyTo(buffer.AsSpan(0, tagSize));
        }

        buffer.AsSpan(0, tagSize).CopyTo(tag);
    }
}