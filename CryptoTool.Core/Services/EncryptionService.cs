using System.Security.Cryptography;
using CryptoTool.Core.Cryptography;
using CryptoTool.Core.Formats;
using CryptoTool.Core.KeyDerivation;

namespace CryptoTool.Core.Services;

public sealed class EncryptionService : IEncryptionService
{
    private const int KeySize = 32;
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
        Span<byte> key = stackalloc byte[KeySize];

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, key);

            byte[] result = new byte[
                checked(EncryptedDataFormat.HeaderSize + data.Length)
            ];

            EncryptedDataFormat.WriteHeader(result, salt, nonce);

            Span<byte> payload = result.AsSpan(
                EncryptedDataFormat.HeaderSize
            );

            data.CopyTo(payload);

            _algorithm.Process(payload, key, nonce, InitialCounter);

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public void Encrypt(Stream input, Stream output, ReadOnlySpan<char> password)
    {
        ValidateStreams(input, output);

        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> key = stackalloc byte[KeySize];

        RandomNumberGenerator.Fill(salt);
        RandomNumberGenerator.Fill(nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, key);

            EncryptedDataFormat.WriteHeader(output, salt, nonce);

            _algorithm.Process(input, output, key, nonce, InitialCounter);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public byte[] Decrypt(ReadOnlySpan<byte> data, ReadOnlySpan<char> password)
    {
        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> key = stackalloc byte[KeySize];

        EncryptedDataFormat.ReadHeader(data, salt, nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, key);

            byte[] result = data
                .Slice(EncryptedDataFormat.HeaderSize)
                .ToArray();

            _algorithm.Process(result, key, nonce, InitialCounter);

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public void Decrypt(Stream input, Stream output, ReadOnlySpan<char> password)
    {
        ValidateStreams(input, output);

        Span<byte> salt = stackalloc byte[EncryptedDataFormat.SaltSize];
        Span<byte> nonce = stackalloc byte[EncryptedDataFormat.NonceSize];
        Span<byte> key = stackalloc byte[KeySize];

        EncryptedDataFormat.ReadHeader(input, salt, nonce);

        try
        {
            _keyDerivation.DeriveKey(password, salt, key);

            _algorithm.Process(input, output, key, nonce, InitialCounter);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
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
}