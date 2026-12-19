using CryptoTool.Core.Cryptography;

namespace CryptoTool.Tests.Cryptography;

public class ChaCha20AlgorithmTests
{
    private readonly ChaCha20Algorithm _algorithm = new();

    [Fact]
    public void QuarterRound_ShouldMatchRfc8439()
    {
        uint a = 0x11111111;
        uint b = 0x01020304;
        uint c = 0x9b8d6f43;
        uint d = 0x01234567;

        ChaCha20Algorithm.QuarterRound(ref a, ref b, ref c, ref d);

        Assert.Equal(0xea2a92f4u, a);
        Assert.Equal(0xcb1cf8ceu, b);
        Assert.Equal(0x4581472eu, c);
        Assert.Equal(0x5881c4bbu, d);
    }

    [Fact]
    public void InitializeState_ShouldMatchRfc8439()
    {
        byte[] key = Convert.FromHexString(
            "000102030405060708090a0b0c0d0e0f" +
            "101112131415161718191a1b1c1d1e1f"
        );

        byte[] nonce = Convert.FromHexString(
            "000000090000004a00000000"
        );

        uint[] expected =
        {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c,
            0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
            0x00000001, 0x09000000, 0x4a000000, 0x00000000
        };

        Span<uint> initialState = stackalloc uint[16];
        ChaCha20Algorithm.InitializeState(initialState, key, nonce, 1);

        Assert.Equal(expected, initialState.ToArray());
    }

    [Fact]
    public void Block_ShouldMatchRfc8439()
    {
        byte[] key = Convert.FromHexString(
            "000102030405060708090a0b0c0d0e0f" +
            "101112131415161718191a1b1c1d1e1f"
        );

        byte[] nonce = Convert.FromHexString(
            "000000090000004a00000000"
        );

        byte[] expected = Convert.FromHexString(
            "10f1e7e4d13b5915500fdd1fa32071c4" +
            "c7d1f4c733c068030422aa9ac3d46c4e" +
            "d2826446079faa0914c2d705d98b02a2" +
            "b5129cd1de164eb9cbd083e8a2503c4e"
        );

        Span<uint> initialState = stackalloc uint[16];
        Span<uint> state = stackalloc uint[16];
        Span<byte> keyStream = stackalloc byte[64];

        ChaCha20Algorithm.InitializeState(initialState, key, nonce, 1);
        ChaCha20Algorithm.Block(initialState, state, keyStream);

        Assert.Equal(expected, keyStream.ToArray());
    }

    [Fact]
    public void Process_ShouldGenerateCorrectConsecutiveBlocks()
    {
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];
        byte[] data = new byte[128];

        byte[] expected = Convert.FromHexString(
            "76b8e0ada0f13d90405d6ae55386bd28" +
            "bdd219b8a08ded1aa836efcc8b770dc7" +
            "da41597c5157488d7724e03fb8d84a37" +
            "6a43b8f41518a11cc387b669b2ee6586" +

            "9f07e7be5551387a98ba977c732d080d" +
            "cb0f29a048e3656912c6533e32ee7aed" +
            "29b721769ce64e43d57133b074d839d5" +
            "31ed1f28510afb45ace10a1f4b794d6f"
        );

        _algorithm.Process(data, key, nonce, counter: 0);

        Assert.Equal(expected, data);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(127)]
    [InlineData(128)]
    [InlineData(129)]
    [InlineData(65536)]
    [InlineData(65537)]
    public void Process_ShouldRestoreOriginalData(int length)
    {
        byte[] original = new byte[length];

        new Random(42).NextBytes(original);

        byte[] data = original.ToArray();

        byte[] key = new byte[32];
        byte[] nonce = new byte[12];

        _algorithm.Process(data, key, nonce);
        _algorithm.Process(data, key, nonce);

        Assert.Equal(original, data);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    public void Process_ShouldRejectInvalidKeyLength(int keyLength)
    {
        byte[] data = new byte[64];
        byte[] key = new byte[keyLength];
        byte[] nonce = new byte[12];

        Assert.Throws<ArgumentException>(() =>
            _algorithm.Process(data, key, nonce));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(11)]
    [InlineData(13)]
    public void Process_ShouldRejectInvalidNonceLength(int nonceLength)
    {
        byte[] data = new byte[64];
        byte[] key = new byte[32];
        byte[] nonce = new byte[nonceLength];

        Assert.Throws<ArgumentException>(() =>
            _algorithm.Process(data, key, nonce));
    }

    [Fact]
    public void Process_ShouldRejectCounterOverflow()
    {
        byte[] data = new byte[65];
        byte[] key = new byte[32];
        byte[] nonce = new byte[12];

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _algorithm.Process(data, key, nonce, uint.MaxValue));
    }

    [Fact]
    public void Process_ShouldAllowLastCounterValue()
    {
        byte[] data = new byte[64];
        byte[] original = data.ToArray();

        byte[] key = new byte[32];
        byte[] nonce = new byte[12];

        _algorithm.Process(data, key, nonce, uint.MaxValue);
        _algorithm.Process(data, key, nonce, uint.MaxValue);

        Assert.Equal(original, data);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(65535)]
    [InlineData(65536)]
    [InlineData(65537)]
    [InlineData(150000)]
    public void Process_StreamShouldMatchSpan(int length)
    {
        byte[] original = new byte[length];

        new Random(42).NextBytes(original);

        byte[] key = new byte[32];
        byte[] nonce = new byte[12];

        byte[] expected = original.ToArray();

        _algorithm.Process(expected, key, nonce);

        using var input = new MemoryStream(original);
        using var output = new MemoryStream();

        _algorithm.Process(input, output, key, nonce);

        Assert.Equal(expected, output.ToArray());
    }
}