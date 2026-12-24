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
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace BountyLens
{
    public static class Ui
    {
        const string Xaml = @"
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation' xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
  Title='Bounty Share Screen' Width='540' Height='720' ResizeMode='CanMinimize' WindowStartupLocation='CenterScreen'
  Background='#070608' Foreground='#F6F4F4' FontFamily='Segoe UI Variable Text, Segoe UI' FontSize='15' UseLayoutRounding='True'>
  <Window.Resources>
    <Style x:Key='H' TargetType='TextBlock'>
      <Setter Property='FontFamily' Value='Palatino Linotype, Georgia'/><Setter Property='FontSize' Value='42'/>
      <Setter Property='FontWeight' Value='Bold'/><Setter Property='TextWrapping' Value='Wrap'/>
    </Style>
    <Style x:Key='Muted' TargetType='TextBlock'>
      <Setter Property='Foreground' Value='#A29EA6'/><Setter Property='TextWrapping' Value='Wrap'/>
      <Setter Property='LineHeight' Value='23'/>
    </Style>
    <Style x:Key='Small' TargetType='TextBlock' BasedOn='{StaticResource Muted}'>
      <Setter Property='FontSize' Value='13.5'/><Setter Property='LineHeight' Value='19'/>
    </Style>
    <Style TargetType='Button'>
      <Setter Property='Height' Value='50'/><Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Background' Value='#FF2D3D'/><Setter Property='Foreground' Value='#FFFFFE'/><Setter Property='BorderBrush' Value='Transparent'/>
      <Setter Property='FontWeight' Value='SemiBold'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
      <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='Button'>
        <Grid>
          <Border x:Name='f' BorderThickness='2' BorderBrush='Transparent' CornerRadius='14' Margin='-4'/>
          <Border x:Name='b' Background='{TemplateBinding Background}' BorderThickness='1' BorderBrush='{TemplateBinding BorderBrush}' CornerRadius='11'>
            <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
          </Border>
        </Grid>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Opacity' Value='0.86'/></Trigger>
          <Trigger Property='IsPressed' Value='True'><Setter TargetName='b' Property='Opacity' Value='0.7'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='f' Property='BorderBrush' Value='#80FFFFFF'/></Trigger>
          <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.35'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key='Plain' TargetType='Button' BasedOn='{StaticResource {x:Type Button}}'>
      <Setter Property='Background' Value='Transparent'/><Setter Property='Foreground' Value='#F6F4F4'/><Setter Property='BorderBrush' Value='#35313A'/>
    </Style>
    <Style TargetType='CheckBox'>
      <Setter Property='Cursor' Value='Hand'/><Setter Property='FocusVisualStyle' Value='{x:Null}'/>
      <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='CheckBox'>
        <DockPanel Background='Transparent'>
          <Border x:Name='box' Width='22' Height='22' CornerRadius='6' BorderThickness='1.5' BorderBrush='#6B6671' Margin='0,1,12,0' VerticalAlignment='Top'>
            <Path x:Name='mark' Data='M4,9.5 L8,13.5 L15,5.5' Stroke='#FFFFFE' StrokeThickness='2.2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/>
          </Border>
          <ContentPresenter/>
        </DockPanel>
        <ControlTemplate.Triggers>
          <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='box' Property='BorderBrush' Value='#F6F4F4'/></Trigger>
          <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='box' Property='BorderBrush' Value='#F6F4F4'/></Trigger>
          <Trigger Property='IsChecked' Value='True'><Setter TargetName='box' Property='Background' Value='#FF2D3D'/><Setter TargetName='box' Property='BorderBrush' Value='#FF2D3D'/><Setter TargetName='mark' Property='Visibility' Value='Visible'/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType='ScrollBar'>
      <Setter Property='Width' Value='6'/><Setter Property='MinWidth' Value='6'/>
      <Setter Property='Template'><Setter.Value><ControlTemplate TargetType='ScrollBar'>
        <Track x:Name='PART_Track' IsDirectionReversed='True'><Track.Thumb><Thumb><Thumb.Template><ControlTemplate TargetType='Thumb'><Border Background='#5A5560' CornerRadius='3'/></ControlTemplate></Thumb.Template></Thumb></Track.Thumb></Track>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
  </Window.Resources>
  <Grid>
    <Ellipse Width='620' Height='620' HorizontalAlignment='Right' VerticalAlignment='Top' Margin='0,-130,-300,0' IsHitTestVisible='False'>
      <Ellipse.Fill><RadialGradientBrush><GradientStop Color='#30FF2D3D' Offset='0'/><GradientStop Color='#00FF2D3D' Offset='1'/></RadialGradientBrush></Ellipse.Fill>
    </Ellipse>
    <Grid>
    <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/></Grid.RowDefinitions>
    <Border BorderBrush='#242127' BorderThickness='0,0,0,1' Padding='32,15'><DockPanel>
      <TextBlock x:Name='Count' DockPanel.Dock='Right' Style='{StaticResource Small}' VerticalAlignment='Center' Text='1 of 3'/>
      <StackPanel Orientation='Horizontal'>
        <Image x:Name='Logo' Width='30' Height='30' RenderOptions.BitmapScalingMode='HighQuality'/>
        <TextBlock Text='Bounty Share Screen' FontWeight='SemiBold' Margin='11,0,0,0' VerticalAlignment='Center'/>
      </StackPanel>
    </DockPanel></Border>

    <DockPanel x:Name='PinPage' Grid.Row='1' Margin='32,0,32,30'>
      <Button x:Name='Continue' DockPanel.Dock='Bottom' Content='Continue' IsEnabled='False'/>
      <StackPanel VerticalAlignment='Center' Margin='0,0,0,24'>
        <TextBlock Style='{StaticResource H}' FontSize='50' TextAlignment='Center'>Enter your <Italic Foreground='#FF2D3D'>PIN</Italic></TextBlock>
        <TextBlock Style='{StaticResource Muted}' TextAlignment='Center' Margin='30,12,30,34' Text='A BountySMP staff member gives you this. It works once and lasts 10 minutes.'/>
        <Grid Height='64'>
          <UniformGrid Rows='1' Columns='8'>
            <Border x:Name='Cell0' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter0' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell1' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter1' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell2' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter2' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell3' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter3' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell4' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter4' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell5' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter5' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell6' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter6' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
            <Border x:Name='Cell7' Margin='3,0' CornerRadius='10' BorderThickness='1' BorderBrush='#2C2930' Background='#0FFFFFFF'><TextBlock x:Name='Letter7' FontFamily='Cascadia Mono, Consolas' FontSize='27' HorizontalAlignment='Center' VerticalAlignment='Center'/></Border>
          </UniformGrid>
          <TextBox x:Name='Pin' MaxLength='8' CharacterCasing='Upper' Opacity='0' FontSize='27' Cursor='IBeam' AutomationProperties.Name='Screenshare PIN, 8 letters and numbers'/>
        </Grid>
        <TextBlock x:Name='PinError' Foreground='#FF8088' TextWrapping='Wrap' TextAlignment='Center' MinHeight='44' Margin='0,18,0,0' AutomationProperties.LiveSetting='Assertive'/>
      </StackPanel>
    </DockPanel>

    <DockPanel x:Name='ConsentPage' Grid.Row='1' Margin='32,16,32,26' Visibility='Collapsed'>
      <Grid DockPanel.Dock='Bottom'><Grid.ColumnDefinitions><ColumnDefinition Width='132'/><ColumnDefinition Width='12'/><ColumnDefinition/></Grid.ColumnDefinitions>
        <Button x:Name='Cancel' Content='Cancel' Style='{StaticResource Plain}'/>
        <Button x:Name='Agree' Grid.Column='2' Content='Agree and scan' IsEnabled='False'/>
      </Grid>
      <CheckBox x:Name='Age' DockPanel.Dock='Bottom' Margin='0,0,0,15'>
        <TextBlock Style='{StaticResource Small}' Foreground='#F6F4F4' Text='I agree to the terms and privacy page. I am 13 or older, and if I am under 18 a parent or guardian is OK with this scan.'/>
      </CheckBox>
      <TextBlock DockPanel.Dock='Bottom' FontSize='13.5' Margin='0,0,0,13'><Hyperlink x:Name='Privacy' Foreground='#FF8088'>Read everything we collect</Hyperlink><Run Text='&#160;&#160;&#160;&#160;&#160;&#160;'/><Hyperlink x:Name='Terms' Foreground='#FF8088'>Terms</Hyperlink></TextBlock>
      <Border DockPanel.Dock='Bottom' BorderBrush='#242127' BorderThickness='0,1' Padding='0,8' Margin='0,0,0,12'><Grid><Grid.ColumnDefinitions><ColumnDefinition Width='118'/><ColumnDefinition/></Grid.ColumnDefinitions>
        <TextBlock Text='Never' FontSize='14' FontWeight='SemiBold' Foreground='#3ECF8E'/>
        <TextBlock Grid.Column='1' Style='{StaticResource Small}' Foreground='#F6F4F4' Text='Passwords, browser history, photos, documents, messages or your screen.'/></Grid></Border>
      <TextBlock DockPanel.Dock='Top' Style='{StaticResource H}'>Before the <Italic Foreground='#FF2D3D'>scan</Italic></TextBlock>
      <TextBlock x:Name='Who' DockPanel.Dock='Top' Style='{StaticResource Muted}' Margin='0,2,0,6'/>
      <ScrollViewer VerticalScrollBarVisibility='Auto' Focusable='False'><StackPanel Margin='0,0,8,0'>
          <Border BorderBrush='#242127' BorderThickness='0,0,0,1' Padding='0,7'><Grid><Grid.ColumnDefinitions><ColumnDefinition Width='118'/><ColumnDefinition/></Grid.ColumnDefinitions>
            <TextBlock Text='Minecraft' FontSize='14' FontWeight='SemiBold'/><TextBlock Grid.Column='1' Style='{StaticResource Small}' Text='Mods, versions, mod lists in your game logs, cheat key settings, x-ray packs and a fingerprint of the game files.'/></Grid></Border>
          <Border BorderBrush='#242127' BorderThickness='0,0,0,1' Padding='0,7'><Grid><Grid.ColumnDefinitions><ColumnDefinition Width='118'/><ColumnDefinition/></Grid.ColumnDefinitions>
            <TextBlock Text='Running game' FontSize='14' FontWeight='SemiBold'/><TextBlock Grid.Column='1' Style='{StaticResource Small}' Text='Its launch files, open jars, loaded libraries and code, changed code, cheat names in its memory and programs that touch it.'/></Grid></Border>
          <Border BorderBrush='#242127' BorderThickness='0,0,0,1' Padding='0,7'><Grid><Grid.ColumnDefinitions><ColumnDefinition Width='118'/><ColumnDefinition/></Grid.ColumnDefinitions>
            <TextBlock Text='Programs' FontSize='14' FontWeight='SemiBold'/><TextBlock Grid.Column='1' Style='{StaticResource Small}' Text='Clickers, macros, scripts, drivers, hidden windows, and what you ran, downloaded or deleted.'/></Grid></Border>
          <Border BorderBrush='#242127' BorderThickness='0,0,0,1' Padding='0,7'><Grid><Grid.ColumnDefinitions><ColumnDefinition Width='118'/><ColumnDefinition/></Grid.ColumnDefinitions>
            <TextBlock Text='Cheat traces' FontSize='14' FontWeight='SemiBold'/><TextBlock Grid.Column='1' Style='{StaticResource Small}' Text='Cheats in your folders, zip files, Recycle Bin, drives and USB sticks, cheat sites, certificates and PowerShell history. Your commands are not sent.'/></Grid></Border>
          <Border BorderBrush='#242127' BorderThickness='0' Padding='0,7'><Grid><Grid.ColumnDefinitions><ColumnDefinition Width='118'/><ColumnDefinition/></Grid.ColumnDefinitions>
            <TextBlock Text='This PC' FontSize='14' FontWeight='SemiBold'/><TextBlock Grid.Column='1' Style='{StaticResource Small}' Text='If it is virtual or used remotely, if logs or the clock were changed, and if you play from this PC and connection. Addresses are not sent.'/></Grid></Border>
      </StackPanel></ScrollViewer>
    </DockPanel>

    <StackPanel x:Name='ScanPage' Grid.Row='1' VerticalAlignment='Center' Margin='32,0,32,0' Visibility='Collapsed'>
      <Grid Width='206' Height='206' Margin='0,0,0,22'>
        <Ellipse x:Name='Glow' Width='150' Height='150' Opacity='0.5'><Ellipse.Fill><RadialGradientBrush><GradientStop Color='#50FF2D3D' Offset='0'/><GradientStop Color='#00FF2D3D' Offset='1'/></RadialGradientBrush></Ellipse.Fill></Ellipse>
        <Ellipse x:Name='Sweep' Stroke='#FF2D3D' StrokeThickness='1.5' Opacity='0.5' StrokeDashArray='34 420' RenderTransformOrigin='0.5,0.5'>
          <Ellipse.RenderTransform><RotateTransform/></Ellipse.RenderTransform>
        </Ellipse>
        <Grid Width='190' Height='190'>
        <Ellipse Stroke='#242127' StrokeThickness='3' Margin='1.5'/>
        <Path x:Name='Ring' Stroke='#FF2D3D' StrokeThickness='3' StrokeStartLineCap='Round' StrokeEndLineCap='Round'/>
        <TextBlock x:Name='Percent' Style='{StaticResource H}' FontSize='52' HorizontalAlignment='Center' VerticalAlignment='Center' Text='0%'/>
        </Grid>
      </Grid>
      <TextBlock x:Name='Step' Style='{StaticResource Muted}' TextAlignment='Center' Foreground='#F6F4F4' FontSize='18' FontWeight='SemiBold' Text='Starting'/>
      <TextBlock x:Name='Eta' Style='{StaticResource Muted}' TextAlignment='Center' Margin='0,2,0,22' Text='Estimating time'/>
      <StackPanel>
          <Border BorderBrush='#242127' BorderThickness='0,1,0,0' Padding='2,9'><DockPanel>
            <Grid DockPanel.Dock='Right' Width='18' Height='18'><Ellipse x:Name='Dot0' Width='7' Height='7' Fill='#4A4650'/><Path x:Name='Check0' Data='M3,9 L7.5,13.5 L15,5' Stroke='#3ECF8E' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/></Grid>
            <TextBlock x:Name='Part0' Text='The running game' FontSize='14' Foreground='#A29EA6'/></DockPanel></Border>
          <Border BorderBrush='#242127' BorderThickness='0,1,0,0' Padding='2,9'><DockPanel>
            <Grid DockPanel.Dock='Right' Width='18' Height='18'><Ellipse x:Name='Dot1' Width='7' Height='7' Fill='#4A4650'/><Path x:Name='Check1' Data='M3,9 L7.5,13.5 L15,5' Stroke='#3ECF8E' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/></Grid>
            <TextBlock x:Name='Part1' Text='Mods' FontSize='14' Foreground='#A29EA6'/></DockPanel></Border>
          <Border BorderBrush='#242127' BorderThickness='0,1,0,0' Padding='2,9'><DockPanel>
            <Grid DockPanel.Dock='Right' Width='18' Height='18'><Ellipse x:Name='Dot2' Width='7' Height='7' Fill='#4A4650'/><Path x:Name='Check2' Data='M3,9 L7.5,13.5 L15,5' Stroke='#3ECF8E' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/></Grid>
            <TextBlock x:Name='Part2' Text='Program history' FontSize='14' Foreground='#A29EA6'/></DockPanel></Border>
          <Border BorderBrush='#242127' BorderThickness='0,1,0,0' Padding='2,9'><DockPanel>
            <Grid DockPanel.Dock='Right' Width='18' Height='18'><Ellipse x:Name='Dot3' Width='7' Height='7' Fill='#4A4650'/><Path x:Name='Check3' Data='M3,9 L7.5,13.5 L15,5' Stroke='#3ECF8E' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/></Grid>
            <TextBlock x:Name='Part3' Text='Files and traces' FontSize='14' Foreground='#A29EA6'/></DockPanel></Border>
          <Border BorderBrush='#242127' BorderThickness='0,1,0,0' Padding='2,9'><DockPanel>
            <Grid DockPanel.Dock='Right' Width='18' Height='18'><Ellipse x:Name='Dot4' Width='7' Height='7' Fill='#4A4650'/><Path x:Name='Check4' Data='M3,9 L7.5,13.5 L15,5' Stroke='#3ECF8E' StrokeThickness='2' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round' Visibility='Collapsed'/></Grid>
            <TextBlock x:Name='Part4' Text='Sending to staff' FontSize='14' Foreground='#A29EA6'/></DockPanel></Border>
      </StackPanel>
      <Border BorderBrush='#242127' BorderThickness='0,1,0,0'/>
      <TextBlock Style='{StaticResource Small}' TextAlignment='Center' Margin='0,16,0,0' Text='Keep Minecraft and this window open.'/>
    </StackPanel>

    <DockPanel x:Name='DonePage' Grid.Row='1' Margin='32,0,32,30' Visibility='Collapsed'>
      <Button x:Name='Close' DockPanel.Dock='Bottom' Content='Close'/>
      <StackPanel VerticalAlignment='Center'>
        <Grid x:Name='Tick' Width='96' Height='96' Margin='0,0,0,28' RenderTransformOrigin='0.5,0.5'>
          <Grid.RenderTransform><ScaleTransform/></Grid.RenderTransform>
          <Ellipse x:Name='TickRing' Stroke='#3ECF8E' StrokeThickness='3'/>
          <Path x:Name='TickMark' Data='M30,49 L43,62 L67,36' Stroke='#3ECF8E' StrokeThickness='5' StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'/>
        </Grid>
        <TextBlock x:Name='DoneTitle' Style='{StaticResource H}' FontSize='50' TextAlignment='Center'/>
        <TextBlock x:Name='DoneText' Style='{StaticResource Muted}' TextAlignment='Center' Margin='20,12,20,0'/>
      </StackPanel>
    </DockPanel>
    </Grid>
  </Grid>
</Window>";

        [System.Runtime.InteropServices.DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);

        // SailSMP wears its own blue; everything else stays the same.
        static string Colours(string xaml)
        {
            if (Config.Community != "SailSMP") return xaml;
            foreach (string pair in new string[] { "FF2D3D>2FB4FF", "FF8088>7DCFFF", "FFFFFE>04101F", "070608>040B16", "242127>12253C", "35313A>1D3A5C", "2C2930>1A3452", "A29EA6>93A9C4" })
                xaml = xaml.Replace(pair.Split('>')[0], pair.Split('>')[1]);
            return xaml;
        }

        static T Get<T>(Window w, string name) where T : class { return w.FindName(name) as T; }

        // Windows has a setting that turns animations off; respect it.
        static bool Moving(Window w) { return w.IsVisible && SystemParameters.ClientAreaAnimation; }

        static DoubleAnimation Ease(double from, double to, int ms)
        {
            DoubleAnimation a = new DoubleAnimation(from, to, TimeSpan.FromMilliseconds(ms));
            a.EasingFunction = new CubicEase();
            return a;
        }

        public static void Show(Window w, string page)
        {
            foreach (string p in new string[] { "PinPage", "ConsentPage", "ScanPage", "DonePage" })
            {
                FrameworkElement e = Get<FrameworkElement>(w, p);
                e.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
                if (p != page || !Moving(w)) continue;
                TranslateTransform slide = new TranslateTransform();
                e.RenderTransform = slide;
                slide.BeginAnimation(TranslateTransform.YProperty, Ease(18, 0, 320));
                e.BeginAnimation(UIElement.OpacityProperty, Ease(0, 1, 260));
            }
            Get<TextBlock>(w, "Count").Text = page == "PinPage" ? "1 of 3" : page == "ConsentPage" ? "2 of 3" : page == "ScanPage" ? "3 of 3" : "";
        }

        const double Usual = 14; // seconds a scan normally takes

        // What to tell the player, from how long the scan has been running.
        public static string TimeLeft(double seconds, bool sending)
        {
            double left = Usual - seconds;
            if (left < -Usual) return "Still working, there is a lot to check on this PC";
            if (sending || left < 4) return "Almost done";
            return "About " + (int)(Math.Ceiling(left / 5) * 5) + " seconds left";
        }

        static readonly string[] Doing = { "Looking at the running game", "Checking mods", "Checking program history", "Checking files and traces" };

        // The parts run side by side. The ring follows the clock and jumps ahead when a part is done, so it never looks stuck.
        static DispatcherTimer Animate(Window w, bool[] finished, Func<bool> sending)
        {
            double shown = 0.01;
            Stopwatch clock = Stopwatch.StartNew();
            DispatcherTimer timer = new DispatcherTimer();
            timer.Interval = TimeSpan.FromMilliseconds(40);
            timer.Tick += delegate
            {
                int done = 0, first = -1;
                for (int i = 0; i < 4; i++) if (finished[i]) done++; else if (first < 0) first = i;
                double seconds = clock.Elapsed.TotalSeconds;
                double target = sending() ? 0.98 : Math.Max(0.2 * done, 0.92 * (1 - Math.Exp(-1.8 * seconds / Usual)));
                shown += Math.Max(0, target - shown) * 0.12;
                SetProgress(w, first < 0 ? "Sending results" : Doing[first], shown, finished);
                Get<TextBlock>(w, "Eta").Text = TimeLeft(seconds, sending());
            };
            if (Moving(w))
            {
                DoubleAnimation turn = new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.8));
                turn.RepeatBehavior = RepeatBehavior.Forever;
                Get<Ellipse>(w, "Sweep").RenderTransform.BeginAnimation(RotateTransform.AngleProperty, turn);
                DoubleAnimation pulse = new DoubleAnimation(0.35, 1, TimeSpan.FromSeconds(1.1));
                pulse.AutoReverse = true;
                pulse.RepeatBehavior = RepeatBehavior.Forever;
                Get<Ellipse>(w, "Glow").BeginAnimation(UIElement.OpacityProperty, pulse);
            }
            timer.Start();
            return timer;
        }

        public static void SetProgress(Window w, string step, double value, bool[] finished)
        {
            value = Math.Max(0, Math.Min(0.999, value));
            double angle = value * 2 * Math.PI, r = 92, c = 95;
            bool sending = Array.TrueForAll(finished, delegate(bool one) { return one; });
            PathFigure f = new PathFigure();
            f.StartPoint = new Point(c, c - r);
            f.Segments.Add(new ArcSegment(new Point(c + r * Math.Sin(angle), c - r * Math.Cos(angle)), new Size(r, r), 0, value > 0.5, SweepDirection.Clockwise, true));
            PathGeometry g = new PathGeometry();
            g.Figures.Add(f);
            Get<Path>(w, "Ring").Data = g;
            Get<TextBlock>(w, "Percent").Text = ((int)Math.Round(value * 100)) + "%";
            Get<TextBlock>(w, "Step").Text = step;
            for (int i = 0; i < 5; i++)
            {
                bool done = i < 4 && finished[i], busy = i < 4 ? !done : sending;
                Get<FrameworkElement>(w, "Check" + i).Visibility = done ? Visibility.Visible : Visibility.Collapsed;
                Ellipse dot = Get<Ellipse>(w, "Dot" + i);
                dot.Visibility = done ? Visibility.Collapsed : Visibility.Visible;
                if (busy) dot.Fill = Get<Path>(w, "Ring").Stroke;
                if (busy || done) Get<TextBlock>(w, "Part" + i).Foreground = w.Foreground;
            }
        }

        public static void Done(Window w, string title, string text)
        {
            // the last word carries the accent, like the headlines on the website
            TextBlock head = Get<TextBlock>(w, "DoneTitle");
            int cut = title.LastIndexOf(' ') + 1;
            head.Text = title.Substring(0, cut);
            System.Windows.Documents.Run last = new System.Windows.Documents.Run(title.Substring(cut));
            last.FontStyle = FontStyles.Italic;
            last.Foreground = Get<Path>(w, "Ring").Stroke;
            head.Inlines.Add(last);
            Get<TextBlock>(w, "DoneText").Text = text;
            bool good = title != "Scan failed";
            if (!good)
            {
                Brush amber = new SolidColorBrush(Color.FromRgb(255, 178, 62));
                Get<Ellipse>(w, "TickRing").Stroke = amber;
                Get<Path>(w, "TickMark").Stroke = amber;
                Get<Path>(w, "TickMark").Data = Geometry.Parse("M48,28 L48,54 M48,67 L48,67.5");
            }
            Show(w, "DonePage");
            if (Moving(w))
            {
                DoubleAnimation pop = Ease(0.4, 1, 450);
                pop.EasingFunction = new BackEase();
                ScaleTransform size = (ScaleTransform)Get<FrameworkElement>(w, "Tick").RenderTransform;
                size.BeginAnimation(ScaleTransform.ScaleXProperty, pop);
                size.BeginAnimation(ScaleTransform.ScaleYProperty, pop);
            }
        }

        // The PIN inside pasted text such as "... type the PIN ABCD2345." or "PIN: abcd2345".
        public static string PinIn(string text)
        {
            if (string.IsNullOrEmpty(text) || text.Length > 2000) return null;
            Match m = Regex.Match(text, "\\bPIN\\b[\\s:]*([A-Za-z0-9]{8})\\b", RegexOptions.IgnoreCase);
            if (!m.Success) m = Regex.Match(text, "^\\s*([A-Za-z0-9]{8})\\s*$");
            return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
        }

        // The download link puts the PIN in the file's name; browsers may add " (1)" to it.
        public static string PinFromFile(string path)
        {
            Match m = Regex.Match(path ?? "", "-([A-HJKMNP-Z2-9]{8})(?:\\s*\\(\\d+\\))?\\.exe$", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
        }

        public static Window Build()
        {
            Window w = (Window)XamlReader.Parse(Colours(Xaml).Replace("Bounty Share Screen", Config.Brand).Replace("BountySMP", Config.Community));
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

            Action draw = delegate
            {
                for (int i = 0; i < 8; i++)
                {
                    Get<TextBlock>(w, "Letter" + i).Text = i < pin.Text.Length ? pin.Text[i].ToString() : "";
                    Get<Border>(w, "Cell" + i).BorderBrush = pin.IsKeyboardFocused && i == Math.Min(7, pin.Text.Length) ? Get<Path>(w, "Ring").Stroke : Get<Button>(w, "Cancel").BorderBrush;
                }
            };
            pin.TextChanged += delegate { next.IsEnabled = pin.Text.Trim().Length == 8; error.Text = ""; draw(); };
            pin.GotKeyboardFocus += delegate { draw(); };
            pin.LostKeyboardFocus += delegate { draw(); };
            // The boxes have no caret, so typing always continues at the end.
            pin.SelectionChanged += delegate { if (pin.SelectionLength == 0 && pin.CaretIndex != pin.Text.Length) pin.CaretIndex = pin.Text.Length; };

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
                    if (e.Error != null) { error.Text = e.Error.Message; pin.Focus(); return; }
                    claim = (Claim)e.Result;
                    Get<TextBlock>(w, "Who").Text = claim.Staff + " asked to screenshare " + claim.Player + ". Only continue if that is you.";
                    Show(w, "ConsentPage");
                };
                job.RunWorkerAsync();
            };
            next.Click += delegate { submit(); };
            // A full PIN continues by itself; nothing is scanned until Agree.
            bool filling = false;
            pin.TextChanged += delegate { if (!filling && pin.Text.Trim().Length == 8) submit(); };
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
                bool[] finished = new bool[4];
                bool sending = false;
                SetProgress(w, "Starting", 0.01, finished);
                DispatcherTimer moving = Animate(w, finished, delegate { return sending; });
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
                    scanner.Content = claim.Content;
                    scanner.DriverNames = claim.Drivers;
                    scanner.CheatIds = claim.CheatIds;
                    scanner.Scripts = claim.Scripts; scanner.Live = claim.Live; scanner.Ours = claim.Ours; scanner.Servers = claim.Servers; scanner.Traits = claim.Traits; scanner.Devices = claim.Devices;
                    scanner.Modules = claim.Modules; scanner.Rooms = claim.Rooms; scanner.Habits = claim.Habits;
                    scanner.Acts = claim.Acts; scanner.JarActs = claim.JarActs; scanner.Labels = claim.Labels;
                    scanner.Finished = delegate(int part) { job.ReportProgress(part); };
                    Dictionary<string, object> result = scanner.Run(claim.Needles, true);
                    result["consent"] = true; // only reachable through "Agree and scan"
                    job.ReportProgress(4);
                    Api.Report(claim, result);
                };
                job.ProgressChanged += delegate(object s, ProgressChangedEventArgs e) { if (e.ProgressPercentage < 4) finished[e.ProgressPercentage] = true; else sending = true; };
                job.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e)
                {
                    moving.Stop();
                    if (e.Error != null) Done(w, "Scan failed", e.Error.Message + " Tell the staff member.");
                    else Done(w, "Sent to staff", "You can close this and delete the file. Nothing was installed.");
                };
                job.RunWorkerAsync();
            };

            w.Loaded += delegate
            {
                pin.Focus();
                // Filled in only: the PIN is used when the player presses Continue (or Enter).
                string carried;
                using (Process self = Process.GetCurrentProcess()) carried = PinFromFile(self.MainModule.FileName);
                if (carried == null) return;
                filling = true;
                pin.Text = carried;
                filling = false;
                next.Focus();
            };
            return w;
        }
    }

    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            Scanner.LongPaths(); // before anything opens a file
            // Below normal priority: the scan gives way to the game.
            using (Process self = Process.GetCurrentProcess()) self.PriorityClass = ProcessPriorityClass.BelowNormal;
            new Application().Run(Ui.Build());
        }
    }
}
