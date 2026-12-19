using System.Threading.Tasks;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace CryptoTool.App.Services;

public static class DialogService
{
    public static async Task ShowErrorAsync(Control source, string message)
    {
        if (TopLevel.GetTopLevel(source) is not Window owner)
            return;

        var dialog = new Window
        {
            Title = "Crypto Tool | Ошибка",
            Width = 340,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };

        var button = new Button
        {
            Content = "ОК",
            HorizontalAlignment = HorizontalAlignment.Right
        };

        button.Click += (_, _) => dialog.Close();

        dialog.Content = new StackPanel
        {
            Margin = new Thickness(16),
            Spacing = 16,

            Children =
            {
                new TextBlock
                {
                    Text = message,
                    TextWrapping = TextWrapping.Wrap
                },
                button
            }
        };

        await dialog.ShowDialog(owner);
    }
}