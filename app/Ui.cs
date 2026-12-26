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
        // How the window looks is in Window.xaml, which is built into the program.
        static System.IO.Stream Part(string name) { return typeof(Ui).Assembly.GetManifestResourceStream(name); }

        [System.Runtime.InteropServices.DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);

        // SailSMP wears its own blue; everything else stays the same.
        static string Colours(string xaml)
        {
            if (!Config.Community.Equals("SailSMP")) return xaml;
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

        const double Usual = 20; // seconds a scan normally takes

        // What to tell the player, from how long the scan has been running.
        public static string TimeLeft(double seconds, bool sending)
        {
            double left = Usual - seconds;
            if (left < -Usual) return "Still working, this can take up to 2 minutes";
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

        // "again": sends the finished scan once more. Without it there is only the Close button.
        public static void Done(Window w, string title, string text, bool again = false)
        {
            Get<Button>(w, "Retry").Visibility = again ? Visibility.Visible : Visibility.Collapsed;
            Get<Button>(w, "Close").Style = again ? Get<Button>(w, "Cancel").Style : Get<Button>(w, "Continue").Style;
            // the last word carries the accent, like the headlines on the website
            TextBlock head = Get<TextBlock>(w, "DoneTitle");
            int cut = title.LastIndexOf(' ') + 1;
            head.Text = title.Substring(0, cut);
            System.Windows.Documents.Run last = new System.Windows.Documents.Run(title.Substring(cut));
            last.FontStyle = FontStyles.Italic;
            last.Foreground = Get<Path>(w, "Ring").Stroke;
            head.Inlines.Add(last);
            Get<TextBlock>(w, "DoneText").Text = text;
            bool good = title == "Sent to staff";
            Brush colour = new SolidColorBrush(good ? Color.FromRgb(62, 207, 142) : Color.FromRgb(255, 178, 62));
            Get<Ellipse>(w, "TickRing").Stroke = colour;
            Get<Path>(w, "TickMark").Stroke = colour;
            Get<Path>(w, "TickMark").Data = Geometry.Parse(good ? "M30,49 L43,62 L67,36" : "M48,28 L48,54 M48,67 L48,67.5");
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

        // Runs work beside the window, so the window never freezes. "done" gets the answer or the error.
        static void Aside<T>(Func<T> work, Action<T, Exception> done)
        {
            BackgroundWorker job = new BackgroundWorker();
            job.DoWork += delegate(object s, DoWorkEventArgs e) { e.Result = work(); };
            job.RunWorkerCompleted += delegate(object s, RunWorkerCompletedEventArgs e) { done(e.Error == null ? (T)e.Result : default(T), e.Error); };
            job.RunWorkerAsync();
        }

        public static Window Build()
        {
            string xaml;
            using (System.IO.StreamReader r = new System.IO.StreamReader(Part("Window.xaml"))) xaml = r.ReadToEnd();
            Window w = (Window)XamlReader.Parse(Colours(xaml).Replace("Bounty Share Screen", Config.Brand).Replace("BountySMP", Config.Community));
            using (System.IO.Stream logo = Part("logo.png"))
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
            Claim claim = null;
            PinPage(w, delegate(Claim c)
            {
                claim = c;
                Get<TextBlock>(w, "Who").Text = c.Staff + " asked to screenshare " + c.Player + ". Only continue if that is you.";
                WatchGame(w);
                Show(w, "ConsentPage");
            });
            CheckBox age = Get<CheckBox>(w, "Age");
            age.Click += delegate { Get<Button>(w, "Agree").IsEnabled = age.IsChecked == true; };
            Get<Button>(w, "Cancel").Click += delegate { w.Close(); };
            Get<Button>(w, "Close").Click += delegate { w.Close(); };
            Get<System.Windows.Documents.Hyperlink>(w, "Terms").Click += delegate { Process.Start(Config.Server + "/terms"); };
            Get<System.Windows.Documents.Hyperlink>(w, "Privacy").Click += delegate { Process.Start(Config.Server + "/privacy"); };
            Get<Button>(w, "Agree").Click += delegate { Scan(w, claim); };
            return w;
        }

        // Eight boxes that show what is typed in one hidden field. "accepted" gets what the server answered.
        static void PinPage(Window w, Action<Claim> accepted)
        {
            TextBox pin = Get<TextBox>(w, "Pin");
            Button next = Get<Button>(w, "Continue");
            TextBlock error = Get<TextBlock>(w, "PinError");
            Action draw = delegate
            {
                for (int i = 0; i < 8; i++)
                {
                    Get<TextBlock>(w, "Letter" + i).Text = i < pin.Text.Length ? pin.Text[i].ToString() : "";
                    Get<Border>(w, "Cell" + i).BorderBrush = pin.IsKeyboardFocused && i == Math.Min(7, pin.Text.Length) ? Get<Path>(w, "Ring").Stroke : Get<Button>(w, "Cancel").BorderBrush;
                }
            };
            Action submit = delegate
            {
                string code = pin.Text.Trim();
                if (code.Length != 8 || !pin.IsEnabled) return;
                pin.IsEnabled = next.IsEnabled = false;
                next.Content = "Checking";
                Aside(delegate { return Api.Claim(code); }, delegate(Claim claim, Exception e)
                {
                    pin.IsEnabled = next.IsEnabled = true;
                    next.Content = "Continue";
                    if (e == null) { accepted(claim); return; }
                    error.Text = e.Message;
                    pin.Focus();
                });
            };
            // A full PIN continues by itself; nothing is scanned until Agree.
            pin.TextChanged += delegate { next.IsEnabled = pin.Text.Trim().Length == 8; error.Text = ""; draw(); if (next.IsEnabled && w.IsLoaded) submit(); };
            pin.GotKeyboardFocus += delegate { draw(); };
            pin.LostKeyboardFocus += delegate { draw(); };
            // The boxes have no caret, so typing always continues at the end.
            pin.SelectionChanged += delegate { if (pin.SelectionLength == 0 && pin.CaretIndex != pin.Text.Length) pin.CaretIndex = pin.Text.Length; };
            pin.KeyDown += delegate(object s, KeyEventArgs e) { if (e.Key == Key.Enter) submit(); };
            next.Click += delegate { submit(); };
            DataObject.AddPastingHandler(pin, delegate(object s, DataObjectPastingEventArgs e)
            {
                string code = PinIn(e.DataObject.GetData(DataFormats.UnicodeText) as string);
                if (code == null) return;
                e.CancelCommand();
                pin.Text = code;
            });
            w.Loaded += delegate
            {
                pin.Focus();
                // The download has the PIN in its name. The same PC can use a PIN again, so opening the app twice does no harm.
                string carried;
                using (Process self = Process.GetCurrentProcess()) carried = PinFromFile(self.MainModule.FileName);
                if (carried != null) pin.Text = carried;
            };
        }

        // Only looks if a Java program with a window is open. Nothing about it is kept or sent.
        static bool GameOpen()
        {
            bool open = false;
            foreach (string name in new string[] { "javaw", "java" })
                foreach (Process p in Process.GetProcessesByName(name))
                    using (p) try { open |= p.MainWindowHandle != IntPtr.Zero; } catch (InvalidOperationException) { }
            return open;
        }

        // A scan without the game open says much less. The hint goes away as soon as the game is there.
        static void WatchGame(Window w)
        {
            FrameworkElement hint = Get<FrameworkElement>(w, "GameHint");
            DispatcherTimer timer = new DispatcherTimer();
            timer.Interval = TimeSpan.FromSeconds(2);
            EventHandler look = delegate
            {
                if (Get<FrameworkElement>(w, "ScanPage").IsVisible) { timer.Stop(); return; }
                Aside<bool>(GameOpen, delegate(bool open, Exception e) { hint.Visibility = open || e != null ? Visibility.Collapsed : Visibility.Visible; });
            };
            timer.Tick += look;
            w.Closed += delegate { timer.Stop(); };
            look(null, null);
            timer.Start();
        }

        static void Scan(Window w, Claim claim)
        {
            Show(w, "ScanPage");
            bool[] finished = new bool[4];
            bool sending = false;
            SetProgress(w, "Starting", 0.01, finished);
            DispatcherTimer moving = Animate(w, finished, delegate { return sending; });
            Aside(delegate
            {
                Scanner scanner = Scanner.ForThisPc();
                claim.GiveTo(scanner);
                scanner.Finished = delegate(int part) { w.Dispatcher.BeginInvoke(new Action(delegate { finished[part] = true; })); };
                Dictionary<string, object> result = scanner.Run(claim.Needles, true);
                result["consent"] = true; // only reachable through "Agree and scan"
                return result;
            }, delegate(Dictionary<string, object> result, Exception e)
            {
                if (e != null) { moving.Stop(); Done(w, "Scan failed", e.Message + " Tell the staff member."); return; }
                sending = true;
                Send(w, claim, result, moving);
            });
        }

        // The finished scan is kept, so a bad connection does not mean scanning again.
        static void Send(Window w, Claim claim, Dictionary<string, object> result, DispatcherTimer moving)
        {
            Aside(delegate { Api.Report(claim, result); return true; }, delegate(bool sent, Exception e)
            {
                if (moving != null) moving.Stop();
                if (e == null) { Done(w, "Sent to staff", "You can close this and delete the file. Nothing was installed."); return; }
                bool again = e is Offline;
                Done(w, again ? "Not sent yet" : "Scan failed", e.Message + (again ? " Your scan is ready, so press Try again." : " Tell the staff member."), again);
                Button retry = Get<Button>(w, "Retry");
                retry.IsEnabled = true; retry.Content = "Try again";
                RoutedEventHandler click = null;
                click = delegate
                {
                    retry.Click -= click;
                    retry.IsEnabled = false; retry.Content = "Sending";
                    Send(w, claim, result, null);
                };
                if (again) retry.Click += click;
            });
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
