using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;

namespace BountyLens
{
    public static class Ui
    {
        const string Xaml = @"
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
  Title='Bounty Share Screen' Width='520' Height='640' ResizeMode='CanMinimize' WindowStartupLocation='CenterScreen'
  Background='#0F1012' Foreground='#ECEBE6' FontFamily='Segoe UI Variable Text, Segoe UI' FontSize='15' UseLayoutRounding='True'>
  <Window.Resources>
    <Style x:Key='H' TargetType='TextBlock'>
      <Setter Property='FontFamily' Value='Bahnschrift'/><Setter Property='FontSize' Value='34'/>
      <Setter Property='FontWeight' Value='SemiBold'/><Setter Property='TextWrapping' Value='Wrap'/>
    </Style>
    <Style x:Key='Muted' TargetType='TextBlock'>
      <Setter Property='Foreground' Value='#9DA1A9'/><Setter Property='TextWrapping' Value='Wrap'/>
      <Setter Property='LineHeight' Value='23'/>
    </Style>
    <Style TargetType='Button'>
      <Setter Property='Height' Value='48'/><Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Background' Value='#ECEBE6'/><Setter Property='Foreground' Value='#0F1012'/>
      <Setter Property='FontWeight' Value='SemiBold'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
      <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'>
        <Border x:Name='b' Background='{TemplateBinding Background}' BorderThickness='2' BorderBrush='Transparent' CornerRadius='4'>
          <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Opacity' Value='0.88'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='#FF5254'/></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.3'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
  </Window.Resources>
  <Grid Margin='36,28,36,32'>
    <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/></Grid.RowDefinitions>
    <StackPanel Orientation='Horizontal'>
      <Grid Width='22' Height='22'><Ellipse Stroke='#FF5254' StrokeThickness='3'/><Ellipse Width='8' Height='8' Fill='#ECEBE6'/></Grid>
      <TextBlock Text='Bounty Share Screen' FontFamily='Bahnschrift' FontSize='19' FontWeight='SemiBold' Margin='11,0,0,0' VerticalAlignment='Center'/>
    </StackPanel>

    <DockPanel x:Name='PinPage' Grid.Row='1' Margin='0,44,0,0'>
      <Button x:Name='Continue' DockPanel.Dock='Bottom' Content='Continue' IsEnabled='False'/>
      <TextBlock x:Name='PinError' DockPanel.Dock='Bottom' Foreground='#FF5254' TextWrapping='Wrap' Margin='0,0,0,14'/>
      <StackPanel VerticalAlignment='Top'>
        <TextBlock Style='{StaticResource H}' Text='Enter your PIN'/>
        <TextBlock Style='{StaticResource Muted}' Margin='0,10,0,28' Text='A BountySMP staff member gives you this. It works once and expires after 10 minutes.'/>
        <Border BorderBrush='#3A3E45' BorderThickness='1' CornerRadius='4' Background='#16181B'>
          <TextBox x:Name='Pin' MaxLength='8' CharacterCasing='Upper' Height='68' FontFamily='Cascadia Mono, Consolas' FontSize='32'
                   HorizontalContentAlignment='Center' VerticalContentAlignment='Center' Background='Transparent' Foreground='#ECEBE6'
                   CaretBrush='#FF5254' BorderThickness='0' AutomationProperties.Name='Screenshare PIN'/>
        </Border>
      </StackPanel>
    </DockPanel>

    <DockPanel x:Name='ConsentPage' Grid.Row='1' Margin='0,36,0,0' Visibility='Collapsed'>
      <Button x:Name='Cancel' DockPanel.Dock='Bottom' Content='Cancel' Background='Transparent' Foreground='#9DA1A9' Height='40' Margin='0,8,0,0'/>
      <Button x:Name='Agree' DockPanel.Dock='Bottom' Content='Agree and scan' IsEnabled='False'/>
      <CheckBox x:Name='Age' DockPanel.Dock='Bottom' Foreground='#ECEBE6' FontSize='13' Margin='0,0,0,16' VerticalContentAlignment='Center'>
        <TextBlock TextWrapping='Wrap' Text='I agree to the terms and privacy page. I am 13 or older, and if I am under 18 a parent or guardian is OK with this scan.'/>
      </CheckBox>
      <StackPanel VerticalAlignment='Top'>
        <TextBlock Style='{StaticResource H}' Text='Before the scan'/>
        <TextBlock x:Name='Who' Style='{StaticResource Muted}' Margin='0,8,0,20'/>
        <TextBlock Text='It checks' FontWeight='SemiBold'/>
        <TextBlock Style='{StaticResource Muted}' Margin='0,4,0,16' Text='Your Minecraft mods, versions and the mod lists in your game logs, the running game and its launch files, auto clickers, and names of .exe and .jar files that were run, opened, downloaded or deleted.'/>
        <TextBlock Text='It never touches' FontWeight='SemiBold'/>
        <TextBlock Style='{StaticResource Muted}' Margin='0,4,0,16' Text='Passwords, browser history, personal files, messages or your screen.'/>
        <TextBlock><Hyperlink x:Name='Privacy' Foreground='#8AB4FF'>Read everything we collect</Hyperlink>   <Hyperlink x:Name='Terms' Foreground='#8AB4FF'>Terms</Hyperlink></TextBlock>
      </StackPanel>
    </DockPanel>

    <StackPanel x:Name='ScanPage' Grid.Row='1' VerticalAlignment='Center' Visibility='Collapsed'>
      <Grid Width='190' Height='190' Margin='0,0,0,34'>
        <Ellipse Stroke='#292C31' StrokeThickness='6'/>
        <Path x:Name='Ring' Stroke='#FF5254' StrokeThickness='6' StrokeStartLineCap='Round' StrokeEndLineCap='Round'/>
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

        public static Window Build()
        {
            Window w = (Window)XamlReader.Parse(Xaml.Replace("Bounty Share Screen", Config.Brand).Replace("BountySMP", Config.Community));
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
            pin.KeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.Enter) submit(); };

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
