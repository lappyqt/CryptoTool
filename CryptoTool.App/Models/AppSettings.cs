namespace CryptoTool.App.Models;

public enum AppTheme
{
    System,
    Light,
    Dark
}

public enum EncryptionAlgorithm
{
    ChaCha20
}

public enum TextFormat
{
    Base64,
    Hex
}

public sealed class AppSettings
{
    public AppTheme Theme { get; set; } = AppTheme.System;

    public EncryptionAlgorithm Algorithm { get; set; }
        = EncryptionAlgorithm.ChaCha20;

    public TextFormat TextFormat { get; set; } = TextFormat.Base64;
}