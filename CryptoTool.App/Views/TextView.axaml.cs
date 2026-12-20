using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Interactivity;
using CryptoTool.Core.Cryptography;
using CryptoTool.Core.KeyDerivation;
using CryptoTool.Core.Services;
using CryptoTool.App.Services;
using System.Text;
using System;
using System.IO;
using Avalonia.Input.Platform;
using CryptoTool.App.Models;
using System.Security.Cryptography;

namespace CryptoTool.App.Views;

public partial class TextView : UserControl
{
    private readonly IEncryptionService _encryptionService;

    public TextView()
    {
        InitializeComponent();

        _encryptionService = new EncryptionService(
            new ChaCha20Algorithm(),
            new Pbkdf2KeyDerivation()
        );
    }

    private async void Encrypt_Click(object? sender, RoutedEventArgs e)
    {
        await ProcessTextAsync(true);
    }

    private async void Decrypt_Click(object? sender, RoutedEventArgs e)
    {
        await ProcessTextAsync(false);
    }

    private async Task ProcessTextAsync(bool encrypt)
    {
        string input = InputTextBox.Text ?? string.Empty;
        string password = PasswordTextBox.Text ?? string.Empty;

        if (string.IsNullOrEmpty(input))
        {
            await DialogService.ShowErrorAsync(this, "Введите исходные данные.");
            return;
        }

        if (string.IsNullOrEmpty(password))
        {
            await DialogService.ShowErrorAsync(this, "Введите пароль.");
            return;
        }

        IsEnabled = false;
        TextFormat format = SettingsService.Current.TextFormat;
        OutputTextBox.Clear();

        try
        {
            string result = await Task.Run(() =>
            {
                if (encrypt)
                {
                    byte[] data = Encoding.UTF8.GetBytes(input);

                    byte[] encrypted = _encryptionService.Encrypt(
                        data, password
                    );

                    return format switch
                    {
                        TextFormat.Hex => Convert.ToHexString(encrypted),
                        _ => Convert.ToBase64String(encrypted)
                    };
                }

                byte[] cipherText = format switch
                {
                    TextFormat.Hex => Convert.FromHexString(input),
                    _ => Convert.FromBase64String(input)
                };

                byte[] decrypted = _encryptionService.Decrypt(
                    cipherText, password
                );

                return new UTF8Encoding(false, true).GetString(decrypted);
            });

            OutputTextBox.Text = result;
        }
        catch (CryptographicException)
        {
            await DialogService.ShowErrorAsync(
                this,
                "Неверный пароль или зашифрованные данные повреждены."
            );
        }
        catch (FormatException)
        {
            await DialogService.ShowErrorAsync(
                this, $"Некорректный формат {format}."
            );
        }
        catch (InvalidDataException)
        {
            await DialogService.ShowErrorAsync(this, "Некорректный формат зашифрованных данных.");
        }
        catch (NotSupportedException)
        {
            await DialogService.ShowErrorAsync(this, "Версия формата не поддерживается.");
        }
        catch (DecoderFallbackException)
        {
            await DialogService.ShowErrorAsync(this, "Не удалось преобразовать результат в текст.");
        }
        catch (Exception)
        {
            await DialogService.ShowErrorAsync(this, "Ошибка при обработке данных.");
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private async void Copy_Click(object? sender, RoutedEventArgs e)
    {
        string? result = OutputTextBox.Text;

        if (string.IsNullOrEmpty(result))
            return;

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;

        if (clipboard is null)
            return;

        try
        {
            await clipboard.SetTextAsync(result);
        }
        catch (Exception)
        {
            await DialogService.ShowErrorAsync(this, "Не удалось скопировать результат.");
        }
    }

    private void Clear_Click(object? sender, RoutedEventArgs e)
    {
        InputTextBox.Clear();
        PasswordTextBox.Clear();
        OutputTextBox.Clear();

        PasswordTextBox.RevealPassword = false;

        InputTextBox.Focus();
    }
}