// https://www.rfc-editor.org/rfc/rfc8439.html

using System.Buffers.Binary;

namespace CryptoTool.Core.Cryptography;

public sealed class ChaCha20Algorithm : IChaCha20Algorithm
{
    private const uint Word0 = 0x61707865;
    private const uint Word1 = 0x3320646e;
    private const uint Word2 = 0x79622d32;
    private const uint Word3 = 0x6b206574;

    public void Process(Span<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter = 1)
    {
        if (key.Length != 32)
            throw new ArgumentException("Key must be 32 bytes.", nameof(key));

        if (nonce.Length != 12)
            throw new ArgumentException("Nonce must be 12 bytes.", nameof(nonce));


        long blockCount = (plaintext.Length + 63L) / 64;
        long availableBlocks = (long) uint.MaxValue - counter + 1;

        if (blockCount > availableBlocks)
            throw new ArgumentOutOfRangeException(nameof(counter));


        if (plaintext.IsEmpty)
            return;

        Span<uint> initialState = stackalloc uint[16];
        Span<uint> state = stackalloc uint[16];
        Span<byte> keyStream = stackalloc byte[64];

        InitializeState(initialState, key, nonce, counter);

        int offset = 0;

        while (offset < plaintext.Length)
        {
            Block(initialState, state, keyStream);

            int blockSize = Math.Min(64, plaintext.Length - offset);
            Span<byte> dataBlock = plaintext.Slice(offset, blockSize);

            for (int i = 0; i < dataBlock.Length; i++)
                dataBlock[i] ^= keyStream[i];

            offset += blockSize;

            if (offset < plaintext.Length)
                initialState[12]++;
        }
    }

    public void Process(
        Stream input, 
        Stream output, 
        ReadOnlySpan<byte> key, 
        ReadOnlySpan<byte> nonce, 
        uint counter = 1)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (!input.CanRead)
            throw new ArgumentException("Stream must be readable.", nameof(input));

        if (!output.CanWrite)
            throw new ArgumentException("Stream must be writable.", nameof(output));

        if (ReferenceEquals(input, output))
            throw new ArgumentException("Streams must be different.");

        if (key.Length != 32)
            throw new ArgumentException("Invalid key length.", nameof(key));

        if (nonce.Length != 12)
            throw new ArgumentException("Invalid nonce length.", nameof(nonce));

        const int bufferSize = 64 * 1024;
        byte[] buffer = new byte[bufferSize];

        ulong currentCounter = counter;

        for (;;)
        {
            int bytesRead = 0;

            while (bytesRead < buffer.Length)
            {
                int read = input.Read(buffer.AsSpan(bytesRead));

                if (read == 0)
                    break;

                bytesRead += read;
            }

            if (bytesRead == 0) 
                break;

            if (currentCounter > uint.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(counter));
            
            Span<byte> dataBlock = buffer.AsSpan(0, bytesRead);
            Process(dataBlock, key, nonce, (uint) currentCounter);
            output.Write(dataBlock);
            currentCounter += (ulong) ((bytesRead + 63) / 64);
        }
    }

    internal static void InitializeState(
        Span<uint> initialState, 
        ReadOnlySpan<byte> key, 
        ReadOnlySpan<byte> nonce, 
        uint counter)
    {
        // Constants
        initialState[0] = Word0;
        initialState[1] = Word1;
        initialState[2] = Word2;
        initialState[3] = Word3;

        // Key
        for (int i = 0; i < 8; i++) 
            initialState[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(i * 4, 4));

        // Counter
        initialState[12] = counter;

        // Nonce
        for (int i = 0; i < 3; i++)
            initialState[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(i * 4, 4));
    }

    private static uint RotateLeft(uint value, int offset) => (value << offset) | (value >> (32 - offset));

    internal static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
    {
        unchecked
        {
            a += b; d ^= a; d = RotateLeft(d, 16);
            c += d; b ^= c; b = RotateLeft(b, 12);
            a += b; d ^= a; d = RotateLeft(d, 8);
            c += d; b ^= c; b = RotateLeft(b, 7);
        }
    }

    private static void InnerBlock(Span<uint> state)
    {
        // Column round
        QuarterRound(ref state[0], ref state[4], ref state[8], ref state[12]);
        QuarterRound(ref state[1], ref state[5], ref state[9], ref state[13]);
        QuarterRound(ref state[2], ref state[6], ref state[10], ref state[14]);
        QuarterRound(ref state[3], ref state[7], ref state[11], ref state[15]);

        // Diagonal round
        QuarterRound(ref state[0], ref state[5], ref state[10], ref state[15]);
        QuarterRound(ref state[1], ref state[6], ref state[11], ref state[12]);
        QuarterRound(ref state[2], ref state[7], ref state[8], ref state[13]);
        QuarterRound(ref state[3], ref state[4], ref state[9], ref state[14]);
    }

    internal static void Block(ReadOnlySpan<uint> initialState, Span<uint> state, Span<byte> keyStream)
    {
        initialState.CopyTo(state);
        for (int i = 0; i < 10; i++) InnerBlock(state);
        
        unchecked
        {
            for (int i = 0; i < 16; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(
                    keyStream.Slice(i * 4, 4),
                    initialState[i] + state[i]
                );   
            }
        }
    }
}