using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CryptoTool.App.Services;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using CryptoTool.Core.Cryptography;
using CryptoTool.Core.KeyDerivation;
using CryptoTool.Core.Services;
using System.Security.Cryptography;

namespace CryptoTool.App.Views;

public partial class FileView : UserControl
{
    private readonly IEncryptionService _encryptionService;

    private string? _selectedFilePath;
    private string? _outputFilePath;

    public FileView()
    {
        InitializeComponent();

        _encryptionService = new EncryptionService(
            new ChaCha20Algorithm(),
            new Pbkdf2KeyDerivation()
        );

        DragDrop.AddDragOverHandler(DropZone, OnDragOver);
        DragDrop.AddDropHandler(DropZone, OnDrop);
    }

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        e.DragEffects = e.DataTransfer.Contains(DataFormat.File)
            ? DragDropEffects.Copy
            : DragDropEffects.None;

        e.Handled = true;
    }

    private void OnDrop(object? sender, DragEventArgs e)
    {
        var files = e.DataTransfer.TryGetFiles()?.ToArray();

        if (files is { Length: 1 } && files[0] is IStorageFile file)
        {
            SelectFile(file);
        }

        e.Handled = true;
    }

    private async void SelectFile_Click(object? sender, RoutedEventArgs e)
    {
        var topLevel = TopLevel.GetTopLevel(this);

        if (topLevel is null)
            return;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(
            new FilePickerOpenOptions
            {
                Title = "Выберите файл",
                AllowMultiple = false
            });

        if (files.Count > 0)
            SelectFile(files[0]);
    }

    private void SelectFile(IStorageFile file)
    {
        string? path = file.TryGetLocalPath();

        if (path is null || !File.Exists(path))
            return;

        _selectedFilePath = path;

        SelectedFileTextBlock.Text = Path.GetFileName(path);

        ResetResult();
    }

    private static string GetOutputPath(string inputPath, bool encrypt)
    {
        if (encrypt)
            return inputPath + ".enc";

        if (!inputPath.EndsWith(".enc", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(inputPath).Length <= 4)
        {
            throw new InvalidDataException(
                "Файл должен иметь расширение .enc."
            );
        }

        return inputPath[..^4];
    }

    private static string GetAvailablePath(string path)
    {
        if (!File.Exists(path) && !Directory.Exists(path))
            return path;

        string directory = Path.GetDirectoryName(path)!;
        string name = Path.GetFileNameWithoutExtension(path);
        string extension = Path.GetExtension(path);

        int index = 1;

        string candidate;

        do
        {
            candidate = Path.Combine(
                directory,
                $"{name} ({index++}){extension}"
            );
        }
        while (File.Exists(candidate) || Directory.Exists(candidate));

        return candidate;
    }

    private async void Encrypt_Click(object? sender, RoutedEventArgs e)
    {
        await ProcessFileAsync(encrypt: true);
    }

    private async void Decrypt_Click(object? sender, RoutedEventArgs e)
    {
        await ProcessFileAsync(encrypt: false);
    }

    private async Task ProcessFileAsync(bool encrypt)
    {
        string? inputPath = _selectedFilePath;
        string password = PasswordTextBox.Text ?? string.Empty;

        if (inputPath is null)
        {
            await DialogService.ShowErrorAsync(this, "Выберите файл.");
            return;
        }

        if (string.IsNullOrEmpty(password))
        {
            await DialogService.ShowErrorAsync(this, "Введите пароль.");
            return;
        }

        IsEnabled = false;
        ResetResult();

        try
        {
            string outputPath = GetAvailablePath(
                GetOutputPath(inputPath, encrypt)
            );

            await Task.Run(() =>
            {
                ProcessFile(inputPath, outputPath, password, encrypt);
            });

            _outputFilePath = outputPath;
            ResultTextBlock.Text = outputPath;

            OpenFileButton.IsEnabled = !encrypt;
            OpenFolderButton.IsEnabled = true;
        }
        catch (CryptographicException)
        {
            await DialogService.ShowErrorAsync(
                this,
                "Неверный пароль или зашифрованные данные повреждены."
            );
        }
        catch (Exception)
        {
            await DialogService.ShowErrorAsync(this, "Не удалось обработать файл.");
        }
        finally
        {
            IsEnabled = true;
        }
    }

    private void ProcessFile(string inputPath, string outputPath, string password, bool encrypt)
    {
        bool created = false;

        try
        {
            using var input = File.OpenRead(inputPath);

            using var output = new FileStream(
                outputPath,
                FileMode.CreateNew,
                FileAccess.Write
            );

            created = true;

            if (encrypt)
                _encryptionService.Encrypt(input, output, password);
            else
                _encryptionService.Decrypt(input, output, password);
        }
        catch
        {
            if (created)
            {
                try
                {
                    File.Delete(outputPath);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }

            throw;
        }
    }

    private async void OpenFile_Click(object? sender, RoutedEventArgs e)
    {
        if (_outputFilePath is null || !File.Exists(_outputFilePath))
        {
            await DialogService.ShowErrorAsync(this, "Файл не найден.");
            return;
        }

        var topLevel = TopLevel.GetTopLevel(this);

        if (topLevel is null)
            return;

        try
        {
            var file = await topLevel.StorageProvider.TryGetFileFromPathAsync(_outputFilePath);

            if (file is null ||
                !await topLevel.Launcher.LaunchFileAsync(file))
            {
                await DialogService.ShowErrorAsync(this, "Не удалось открыть файл.");
            }
        }
        catch (Exception)
        {
            await DialogService.ShowErrorAsync(this, "Ошибка при открытии файла.");
        }
    }

    private async void OpenFolder_Click(object? sender, RoutedEventArgs e)
    {
        if (_outputFilePath is null)
            return;

        string? directory = Path.GetDirectoryName(_outputFilePath);

        if (directory is null || !Directory.Exists(directory))
        {
            await DialogService.ShowErrorAsync(this, "Папка не найдена.");
            return;
        }

        var topLevel = TopLevel.GetTopLevel(this);

        if (topLevel is null)
            return;

        try
        {
            var folder = await topLevel.StorageProvider
                .TryGetFolderFromPathAsync(directory);

            if (folder is null ||
                !await topLevel.Launcher.LaunchFileAsync(folder))
            {
                await DialogService.ShowErrorAsync(this, "Не удалось открыть папку.");
            }
        }
        catch (Exception)
        {
            await DialogService.ShowErrorAsync(this, "Ошибка при открытии папки.");
        }
    }

    private void ResetResult()
    {
        _outputFilePath = null;

        ResultTextBlock.Text = string.Empty;

        OpenFileButton.IsEnabled = false;
        OpenFolderButton.IsEnabled = false;
    }
}