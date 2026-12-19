using System;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
using CryptoTool.App.Models;
using CryptoTool.App.Services;

namespace CryptoTool.App.Views;

public partial class SettingsView : UserControl
{
    public SettingsView()
    {
        InitializeComponent();
        InitializeSettings();

        ThemeComboBox.SelectionChanged += SettingsChanged;
        AlgorithmComboBox.SelectionChanged += SettingsChanged;
        TextFormatComboBox.SelectionChanged += SettingsChanged;
    }

    private void InitializeSettings()
    {
        ThemeComboBox.SelectedIndex = SettingsService.Current.Theme switch
        {
            AppTheme.Light => 1,
            AppTheme.Dark => 2,
            _ => 0
        };

        AlgorithmComboBox.SelectedIndex = 0;

        TextFormatComboBox.SelectedIndex =
            SettingsService.Current.TextFormat == TextFormat.Hex ? 1 : 0;
    }

    private async void SettingsChanged(object? sender, SelectionChangedEventArgs e)
    {
        var settings = SettingsService.Current;

        settings.Theme = ThemeComboBox.SelectedIndex switch
        {
            1 => AppTheme.Light,
            2 => AppTheme.Dark,
            _ => AppTheme.System
        };

        settings.Algorithm = EncryptionAlgorithm.ChaCha20;

        settings.TextFormat = TextFormatComboBox.SelectedIndex == 1
            ? TextFormat.Hex
            : TextFormat.Base64;

        if (Application.Current is { } application)
            application.RequestedThemeVariant = SettingsService.GetTheme();

        try
        {
            SettingsService.Save();
        }
        catch (Exception)
        {
            await DialogService.ShowErrorAsync(
                this, "Не удалось сохранить настройки."
            );
        }
    }
}