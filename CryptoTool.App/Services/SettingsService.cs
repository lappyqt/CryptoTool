using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using Avalonia.Styling;
using CryptoTool.App.Models;

namespace CryptoTool.App.Services;

public static class SettingsService
{
    private static readonly string SettingsDirectory = Path.Combine(
        Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData
        ),
        "CryptoTool"
    );

    private static readonly string SettingsPath = Path.Combine(
        SettingsDirectory,
        "settings.json"
    );

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters =
        {
            new JsonStringEnumConverter(allowIntegerValues: false)
        }
    };

    public static AppSettings Current { get; private set; } = new();

    public static void Load()
    {
        try
        {
            if (!File.Exists(SettingsPath))
                return;

            string json = File.ReadAllText(SettingsPath);

            Current = JsonSerializer.Deserialize<AppSettings>(
                json, JsonOptions
            ) ?? new AppSettings();
        }
        catch (JsonException)
        {
            Current = new AppSettings();
        }
        catch (IOException)
        {
            Current = new AppSettings();
        }
        catch (UnauthorizedAccessException)
        {
            Current = new AppSettings();
        }
    }

    public static void Save()
    {
        Directory.CreateDirectory(SettingsDirectory);

        string json = JsonSerializer.Serialize(
            Current, JsonOptions
        );

        File.WriteAllText(SettingsPath, json);
    }

    public static ThemeVariant GetTheme()
    {
        return Current.Theme switch
        {
            AppTheme.Light => ThemeVariant.Light,
            AppTheme.Dark => ThemeVariant.Dark,
            _ => ThemeVariant.Default
        };
    }
}