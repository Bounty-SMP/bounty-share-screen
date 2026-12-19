using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;

namespace BountyLens
{
    public static class Ui
    {
        const string Xaml = @"
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
  Title='Bounty Share Screen' Width='520' Height='690' ResizeMode='CanMinimize' WindowStartupLocation='CenterScreen'
  Background='#0A0A0C' Foreground='#F6F4F4' FontFamily='Segoe UI Variable Text, Segoe UI' FontSize='15' UseLayoutRounding='True'>
  <Window.Resources>
    <Style x:Key='H' TargetType='TextBlock'>
      <Setter Property='FontFamily' Value='Bahnschrift'/><Setter Property='FontSize' Value='34'/>
      <Setter Property='FontWeight' Value='SemiBold'/><Setter Property='TextWrapping' Value='Wrap'/>
    </Style>
    <Style x:Key='Muted' TargetType='TextBlock'>
      <Setter Property='Foreground' Value='#9D9AA1'/><Setter Property='TextWrapping' Value='Wrap'/>
      <Setter Property='LineHeight' Value='23'/>
    </Style>
    <Style TargetType='Button'>
      <Setter Property='Height' Value='48'/><Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Background' Value='#FF2D3D'/><Setter Property='Foreground' Value='#FFFFFF'/>
      <Setter Property='FontWeight' Value='SemiBold'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
      <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'>
        <Border x:Name='b' Background='{TemplateBinding Background}' BorderThickness='2' BorderBrush='Transparent' CornerRadius='10'>
          <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Opacity' Value='0.88'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='#FF2D3D'/></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.3'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
  </Window.Resources>
  <Grid Margin='36,28,36,32'>
    <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/></Grid.RowDefinitions>
    <StackPanel Orientation='Horizontal'>
      <Image x:Name='Logo' Width='34' Height='34' RenderOptions.BitmapScalingMode='HighQuality'/>
      <TextBlock Text='Bounty Share Screen' FontFamily='Bahnschrift' FontSize='19' FontWeight='SemiBold' Margin='11,0,0,0' VerticalAlignment='Center'/>
    </StackPanel>

    <DockPanel x:Name='PinPage' Grid.Row='1' Margin='0,44,0,0'>
      <Button x:Name='Continue' DockPanel.Dock='Bottom' Content='Continue' IsEnabled='False'/>
      <TextBlock x:Name='PinError' DockPanel.Dock='Bottom' Foreground='#FF2D3D' TextWrapping='Wrap' Margin='0,0,0,14'/>
      <StackPanel VerticalAlignment='Top'>
        <TextBlock Style='{StaticResource H}' Text='Enter your PIN'/>
        <TextBlock Style='{StaticResource Muted}' Margin='0,10,0,28' Text='A BountySMP staff member gives you this. It works once and expires after 10 minutes.'/>
        <Border BorderBrush='#27272C' BorderThickness='1' CornerRadius='12' Background='#151518'>
          <TextBox x:Name='Pin' MaxLength='8' CharacterCasing='Upper' Height='68' FontFamily='Cascadia Mono, Consolas' FontSize='32'
                   HorizontalContentAlignment='Center' VerticalContentAlignment='Center' Background='Transparent' Foreground='#F6F4F4'
                   CaretBrush='#FF2D3D' BorderThickness='0' AutomationProperties.Name='Screenshare PIN'/>
        </Border>
      </StackPanel>
    </DockPanel>

    <DockPanel x:Name='ConsentPage' Grid.Row='1' Margin='0,36,0,0' Visibility='Collapsed'>
      <Button x:Name='Cancel' DockPanel.Dock='Bottom' Content='Cancel' Background='Transparent' Foreground='#9D9AA1' Height='40' Margin='0,8,0,0'/>
      <Button x:Name='Agree' DockPanel.Dock='Bottom' Content='Agree and scan' IsEnabled='False'/>
      <CheckBox x:Name='Age' DockPanel.Dock='Bottom' Foreground='#F6F4F4' FontSize='13' Margin='0,0,0,16' VerticalContentAlignment='Center'>
        <TextBlock TextWrapping='Wrap' Text='I agree to the terms and privacy page. I am 13 or older, and if I am under 18 a parent or guardian is OK with this scan.'/>
      </CheckBox>
      <StackPanel VerticalAlignment='Top'>
        <TextBlock Style='{StaticResource H}' Text='Before the scan'/>
        <TextBlock x:Name='Who' Style='{StaticResource Muted}' Margin='0,8,0,20'/>
        <Border Background='#151518' BorderBrush='#27272C' BorderThickness='1' CornerRadius='12' Padding='16,14' Margin='0,0,0,14'>
          <StackPanel>
        <TextBlock Text='It checks' FontWeight='SemiBold'/>
        <TextBlock Style='{StaticResource Muted}' Margin='0,4,0,16' Text='Your Minecraft mods, versions and the mod lists in your game logs, the running game and its launch files, auto clickers, names of .exe and .jar files that were run, opened, downloaded or deleted, and your PowerShell history for cheat names and log-wiping commands (the commands themselves are not sent), cheat-named files in your Desktop, Documents and temp folders, startup programs, cheat drivers, running macro scripts and whether this is a virtual machine.'/>
        <TextBlock Text='It never touches' FontWeight='SemiBold'/>
        <TextBlock Style='{StaticResource Muted}' Margin='0,4,0,0' Text='Passwords, browser history, personal files, messages or your screen.'/>
          </StackPanel>
        </Border>
        <TextBlock><Hyperlink x:Name='Privacy' Foreground='#FF8088'>Read everything we collect</Hyperlink>   <Hyperlink x:Name='Terms' Foreground='#FF8088'>Terms</Hyperlink></TextBlock>
      </StackPanel>
    </DockPanel>

    <StackPanel x:Name='ScanPage' Grid.Row='1' VerticalAlignment='Center' Visibility='Collapsed'>
      <Grid Width='190' Height='190' Margin='0,0,0,34'>
        <Ellipse Stroke='#27272C' StrokeThickness='6'/>
        <Path x:Name='Ring' Stroke='#FF2D3D' StrokeThickness='6' StrokeStartLineCap='Round' StrokeEndLineCap='Round'/>
        <TextBlock x:Name='Percent' Style='{StaticResource H}' FontSize='44' HorizontalAlignment='Center' VerticalAlignment='Center' Text='0%'/>
      </Grid>
      <TextBlock x:Name='Step' Style='{StaticResource Muted}' TextAlignment='Center' Text='Starting'/>
      <TextBlock Style='{StaticResource Muted}' TextAlignment='Center' FontSize='13' Margin='0,8,0,0' Text='Keep Minecraft and this window open.'/>
    </StackPanel>

    <DockPanel x:Name='DonePage' Grid.Row='1' Margin='0,44,0,0' Visibility='Collapsed'>
      <Button x:Name='Close' DockPanel.Dock='Bottom' Content='Close'/>
      <StackPanel VerticalAlignment='Center'>
        <TextBlock x:Name='DoneTitle' Style='{StaticResource H}' TextAlignment='Center'/>
        <TextBlock x:Name='DoneText' Style='{StaticResource Muted}' TextAlignment='Center' Margin='0,10,0,0'/>
      </StackPanel>
    </DockPanel>
  </Grid>
</Window>";

        [System.Runtime.InteropServices.DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);

        static T Get<T>(Window w, string name) where T : class { return w.FindName(name) as T; }

        public static void Show(Window w, string page)
        {
            foreach (string p in new string[] { "PinPage", "ConsentPage", "ScanPage", "DonePage" })
                Get<FrameworkElement>(w, p).Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
        }

        public static void SetProgress(Window w, string step, double value)
        {
            value = Math.Max(0, Math.Min(0.999, value));
            double angle = value * 2 * Math.PI, r = 92, c = 95;
            PathFigure f = new PathFigure();
            f.StartPoint = new Point(c, c - r);
            f.Segments.Add(new ArcSegment(new Point(c + r * Math.Sin(angle), c - r * Math.Cos(angle)), new Size(r, r), 0, value > 0.5, SweepDirection.Clockwise, true));
            PathGeometry g = new PathGeometry();
            g.Figures.Add(f);
            Get<Path>(w, "Ring").Data = g;
            Get<TextBlock>(w, "Percent").Text = ((int)Math.Round(value * 100)) + "%";
            Get<TextBlock>(w, "Step").Text = step;
        }

        static void Done(Window w, string title, string text)
        {
            Get<TextBlock>(w, "DoneTitle").Text = title;
            Get<TextBlock>(w, "DoneText").Text = text;
            Show(w, "DonePage");
        }

        // The PIN inside pasted text such as "... type the PIN ABCD2345." or "PIN: abcd2345".
        public static string PinIn(string text)
        {
            if (string.IsNullOrEmpty(text) || text.Length > 2000) return null;
            Match m = Regex.Match(text, "\\bPIN\\b[\\s:]*([A-Za-z0-9]{8})\\b", RegexOptions.IgnoreCase);
            if (!m.Success) m = Regex.Match(text, "^\\s*([A-Za-z0-9]{8})\\s*$");
            return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
        }

        public static Window Build()
        {
            Window w = (Window)XamlReader.Parse(Xaml.Replace("Bounty Share Screen", Config.Brand).Replace("BountySMP", Config.Community));
            using (System.IO.Stream logo = typeof(Ui).Assembly.GetManifestResourceStream("logo.png"))
            {
                BitmapImage image = new BitmapImage();
                image.BeginInit();
                image.CacheOption = BitmapCacheOption.OnLoad;
                image.StreamSource = logo;
                image.EndInit();
                Get<Image>(w, "Logo").Source = image;
                w.Icon = image;
            }
            // Dark title bar to match the window; older Windows ignores it.
            w.SourceInitialized += delegate
            {
                int on = 1;
                DwmSetWindowAttribute(new System.Windows.Interop.WindowInteropHelper(w).Handle, 20, ref on, 4);
            };
            TextBox pin = Get<TextBox>(w, "Pin");
            Button next = Get<Button>(w, "Continue");
            TextBlock error = Get<TextBlock>(w, "PinError");
            Claim claim = null;

            pin.TextChanged += delegate { next.IsEnabled = pin.Text.Trim().Length == 8; error.Text = ""; };

            Action submit = delegate
            {
                string code = pin.Text.Trim();
                if (code.Length != 8 || !pin.IsEnabled) return;
                pin.IsEnabled = next.IsEnabled = false;
                next.Content = "Checking";
                BackgroundWorker job = new BackgroundWorker();
                job.DoWork += delegate(object s, DoWorkEventArgs e) { e.Result = Api.Claim(code); };
                job.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
                {
                    pin.IsEnabled = next.IsEnabled = true;
                    next.Content = "Continue";
                    if (e.Error != null) { error.Text = e.Error.Message; return; }
                    claim = (Claim)e.Result;
                    Get<TextBlock>(w, "Who").Text = claim.Staff + " asked to screenshare " + claim.Player + ". Only continue if that is you.";
                    Show(w, "ConsentPage");
                };
                job.RunWorkerAsync();
            };
            next.Click += delegate { submit(); };
            // A full PIN continues by itself; nothing is scanned until Agree.
            pin.TextChanged += delegate { if (pin.Text.Trim().Length == 8) submit(); };
            pin.KeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.Enter) submit(); };
            DataObject.AddPastingHandler(pin, delegate(object s, DataObjectPastingEventArgs e)
            {
                string code = PinIn(e.DataObject.GetData(DataFormats.UnicodeText) as string);
                if (code == null) return;
                e.CancelCommand();
                pin.Text = code;
            });

            CheckBox age = Get<CheckBox>(w, "Age");
            age.Click += delegate { Get<Button>(w, "Agree").IsEnabled = age.IsChecked == true; };

            Get<Button>(w, "Cancel").Click += delegate { w.Close(); };
            Get<Button>(w, "Close").Click += delegate { w.Close(); };
            Get<System.Windows.Documents.Hyperlink>(w, "Terms").Click += delegate { Process.Start(Config.Server + "/terms"); };
            Get<System.Windows.Documents.Hyperlink>(w, "Privacy").Click += delegate { Process.Start(Config.Server + "/privacy"); };

            Get<Button>(w, "Agree").Click += delegate
            {
                Show(w, "ScanPage");
                SetProgress(w, "Starting", 0.01);
                BackgroundWorker job = new BackgroundWorker();
                job.WorkerReportsProgress = true;
                job.DoWork += delegate
                {
                    Scanner scanner = Scanner.ForThisPc();
                    scanner.ProgramPatterns = claim.Programs;
                    scanner.Domains = claim.Domains;
                    scanner.Folders = claim.Folders;
                    scanner.Names = claim.Names;
                    scanner.Commands = claim.Commands;
                    scanner.Modules = claim.Modules;
                    scanner.Progress = delegate(string step, double value) { job.ReportProgress((int)(value * 100), step); };
                    Dictionary<string, object> result = scanner.Run(claim.Needles, true);
                    result["consent"] = true; // only reachable through "Agree and scan"
                    Api.Report(claim, result);
                };
                job.ProgressChanged += delegate(object s, ProgressChangedEventArgs e) { SetProgress(w, (string)e.UserState, e.ProgressPercentage / 100.0); };
                job.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
                {
                    if (e.Error != null) Done(w, "Scan failed", e.Error.Message + " Tell the staff member.");
                    else Done(w, "Sent to staff", "You can close this and delete the file. Nothing was installed.");
                };
                job.RunWorkerAsync();
            };

            w.Loaded += delegate { pin.Focus(); };
            return w;
        }
    }

    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            // Below normal priority: the scan gives way to the game.
            using (Process self = Process.GetCurrentProcess()) self.PriorityClass = ProcessPriorityClass.BelowNormal;
            new Application().Run(Ui.Build());
        }
    }
}
