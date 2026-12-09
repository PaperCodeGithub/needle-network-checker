using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NeedleSetup
{
    static class Program
    {
        private const string AppName = "Needle";
        private const string AppVersion = "0.1.0";
        private const string ResourceName = "needle-app.zip";
        private const string UninstallRegKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Needle";

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern IntPtr SendMessageTimeout(
            IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
            uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        private static readonly IntPtr HWND_BROADCAST = new IntPtr(0xffff);
        private const uint WM_SETTINGCHANGE = 0x001A;
        private const uint SMTO_ABORTIFHUNG = 0x0002;

        [STAThread]
        static int Main(string[] args)
        {
            bool silent = args.Any(a => a.Equals("--silent", StringComparison.OrdinalIgnoreCase)
                                     || a.Equals("/S", StringComparison.OrdinalIgnoreCase));
            bool uninstall = args.Any(a => a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase));

            string defaultDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs", "Needle");

            string customDir = defaultDir;
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (args[i].Equals("--dir", StringComparison.OrdinalIgnoreCase))
                {
                    customDir = Path.GetFullPath(args[i + 1]);
                }
            }

            if (uninstall)
            {
                return RunUninstall(silent);
            }

            if (silent)
            {
                try
                {
                    InstallFiles(customDir, addToPath: true, progress: null);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Install failed: " + ex.Message);
                    return 1;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm(customDir));
            return 0;
        }

        private static void Report(Action<int, string> progress, int pct, string msg)
        {
            if (progress != null) progress(pct, msg);
        }

        public static void InstallFiles(string installDir, bool addToPath, Action<int, string> progress)
        {
            Report(progress, 10, "Preparing installation directory...");
            if (Directory.Exists(installDir))
            {
                // Clean old app/runtime folders while preserving any unrelated user files if needed
                string appSub = Path.Combine(installDir, "app");
                string rtSub = Path.Combine(installDir, "runtime");
                if (Directory.Exists(appSub)) Directory.Delete(appSub, true);
                if (Directory.Exists(rtSub)) Directory.Delete(rtSub, true);
            }
            Directory.CreateDirectory(installDir);

            Report(progress, 25, "Extracting Needle and runtime...");
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream stream = asm.GetManifestResourceStream(ResourceName))
            {
                if (stream == null)
                {
                    throw new InvalidOperationException("Embedded payload '" + ResourceName + "' not found.");
                }

                using (ZipArchive archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    int total = archive.Entries.Count;
                    int count = 0;
                    string fullDest = Path.GetFullPath(installDir) + Path.DirectorySeparatorChar;

                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        count++;
                        string destPath = Path.GetFullPath(Path.Combine(installDir, entry.FullName));
                        if (!destPath.StartsWith(fullDest, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new IOException("Blocked unsafe zip entry: " + entry.FullName);
                        }

                        if (string.IsNullOrEmpty(entry.Name))
                        {
                            Directory.CreateDirectory(destPath);
                        }
                        else
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(destPath));
                            entry.ExtractToFile(destPath, overwrite: true);
                        }

                        if (total > 0 && count % 15 == 0)
                        {
                            int pct = 25 + (int)(55.0 * count / total);
                            Report(progress, pct, "Extracting files (" + count + "/" + total + ")...");
                        }
                    }
                }
            }

            Report(progress, 85, "Creating uninstaller...");
            string selfExe = Assembly.GetExecutingAssembly().Location;
            string uninstallerPath = Path.Combine(installDir, "uninstall.exe");
            if (!string.Equals(Path.GetFullPath(selfExe), Path.GetFullPath(uninstallerPath), StringComparison.OrdinalIgnoreCase))
            {
                File.Copy(selfExe, uninstallerPath, overwrite: true);
            }

            if (addToPath)
            {
                Report(progress, 92, "Updating user PATH...");
                AddToUserPath(installDir);
            }

            Report(progress, 96, "Registering application...");
            RegisterUninstaller(installDir, uninstallerPath);

            Report(progress, 100, "Installation complete!");
        }

        private static void AddToUserPath(string dir)
        {
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Environment", writable: true))
            {
                if (key == null) return;
                string current = key.GetValue("Path", "", RegistryValueOptions.DoNotExpandEnvironmentNames) as string ?? "";
                string[] parts = current.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                bool exists = parts.Any(p => string.Equals(p.Trim().TrimEnd('\\'), dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
                if (!exists)
                {
                    string updated = string.IsNullOrWhiteSpace(current)
                        ? dir
                        : current.TrimEnd(';') + ";" + dir;
                    key.SetValue("Path", updated, RegistryValueKind.ExpandString);
                    BroadcastEnvironmentChange();
                }
            }
        }

        private static void RemoveFromUserPath(string dir)
        {
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey("Environment", writable: true))
            {
                if (key == null) return;
                string current = key.GetValue("Path", "", RegistryValueOptions.DoNotExpandEnvironmentNames) as string ?? "";
                var remaining = current
                    .Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries)
                    .Where(p => !string.Equals(p.Trim().TrimEnd('\\'), dir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                    .ToArray();
                key.SetValue("Path", string.Join(";", remaining), RegistryValueKind.ExpandString);
                BroadcastEnvironmentChange();
            }
        }

        private static void RegisterUninstaller(string installDir, string uninstallerPath)
        {
            using (RegistryKey key = Registry.CurrentUser.CreateSubKey(UninstallRegKey))
            {
                if (key == null) return;
                key.SetValue("DisplayName", AppName + " CLI");
                key.SetValue("DisplayVersion", AppVersion);
                key.SetValue("Publisher", "Needle");
                key.SetValue("InstallLocation", installDir);
                key.SetValue("UninstallString", "\"" + uninstallerPath + "\" --uninstall");
                key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }
        }

        private static int RunUninstall(bool silent)
        {
            string installDir = null;
            using (RegistryKey key = Registry.CurrentUser.OpenSubKey(UninstallRegKey))
            {
                if (key != null)
                {
                    installDir = key.GetValue("InstallLocation") as string;
                }
            }

            if (string.IsNullOrEmpty(installDir))
            {
                installDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            }

            if (!silent)
            {
                DialogResult confirm = MessageBox.Show(
                    "Remove Needle CLI from:\n" + installDir + "?",
                    "Uninstall Needle",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question);
                if (confirm != DialogResult.Yes) return 0;
            }

            try
            {
                RemoveFromUserPath(installDir);
                Registry.CurrentUser.DeleteSubKeyTree(UninstallRegKey, throwOnMissingSubKey: false);

                // Schedule self-deletion after process exits if running from inside installDir
                string selfExe = Assembly.GetExecutingAssembly().Location;
                if (Directory.Exists(installDir))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = "cmd.exe",
                        Arguments = "/c timeout /t 2 /nobreak >nul & rmdir /s /q \"" + installDir + "\"",
                        CreateNoWindow = true,
                        UseShellExecute = false
                    });
                }

                if (!silent)
                {
                    MessageBox.Show("Needle has been uninstalled.", "Uninstall Needle",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                return 0;
            }
            catch (Exception ex)
            {
                if (!silent)
                {
                    MessageBox.Show("Uninstall failed: " + ex.Message, "Uninstall Needle",
                        MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                return 1;
            }
        }

        private static void BroadcastEnvironmentChange()
        {
            UIntPtr result;
            SendMessageTimeout(HWND_BROADCAST, WM_SETTINGCHANGE, UIntPtr.Zero, "Environment",
                SMTO_ABORTIFHUNG, 2000, out result);
        }
    }

    sealed class SetupForm : Form
    {
        private readonly TextBox _dirBox;
        private readonly Button _browseBtn;
        private readonly CheckBox _pathCheck;
        private readonly ProgressBar _progressBar;
        private readonly Label _statusLabel;
        private readonly Button _installBtn;
        private readonly Button _cancelBtn;
        private bool _installed;

        public SetupForm(string defaultDir)
        {
            Text = "Needle 0.1.0 Setup";
            ClientSize = new Size(480, 270);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f);

            var headerPanel = new Panel
            {
                Dock = DockStyle.Top,
                Height = 68,
                BackColor = Color.FromArgb(24, 34, 48)
            };
            var titleLabel = new Label
            {
                Text = "Needle Setup (v0.1.0)",
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 13f, FontStyle.Bold),
                Location = new Point(18, 12),
                AutoSize = true
            };
            var subLabel = new Label
            {
                Text = "Lightweight HTTP vulnerability scanner — self-contained CLI",
                ForeColor = Color.FromArgb(190, 205, 220),
                Location = new Point(19, 40),
                AutoSize = true
            };
            headerPanel.Controls.Add(titleLabel);
            headerPanel.Controls.Add(subLabel);

            var dirLabel = new Label
            {
                Text = "Install location:",
                Location = new Point(18, 84),
                AutoSize = true
            };

            _dirBox = new TextBox
            {
                Text = defaultDir,
                Location = new Point(18, 108),
                Width = 352
            };

            _browseBtn = new Button
            {
                Text = "Browse...",
                Location = new Point(378, 106),
                Width = 84,
                Height = 27
            };
            _browseBtn.Click += (s, e) =>
            {
                using (var dlg = new FolderBrowserDialog())
                {
                    dlg.SelectedPath = _dirBox.Text;
                    if (dlg.ShowDialog() == DialogResult.OK)
                    {
                        _dirBox.Text = Path.Combine(dlg.SelectedPath, "Needle");
                    }
                }
            };

            _pathCheck = new CheckBox
            {
                Text = "Add Needle to user PATH (recommended)",
                Checked = true,
                Location = new Point(18, 144),
                AutoSize = true
            };

            _progressBar = new ProgressBar
            {
                Location = new Point(18, 178),
                Width = 444,
                Height = 20,
                Minimum = 0,
                Maximum = 100
            };

            _statusLabel = new Label
            {
                Text = "Ready to install. No Java installation required.",
                Location = new Point(18, 204),
                Width = 444,
                AutoSize = false
            };

            _installBtn = new Button
            {
                Text = "Install",
                Location = new Point(284, 228),
                Width = 86,
                Height = 30
            };
            _installBtn.Click += OnInstallClick;

            _cancelBtn = new Button
            {
                Text = "Cancel",
                Location = new Point(376, 228),
                Width = 86,
                Height = 30
            };
            _cancelBtn.Click += (s, e) => Close();

            Controls.AddRange(new Control[]
            {
                headerPanel, dirLabel, _dirBox, _browseBtn,
                _pathCheck, _progressBar, _statusLabel,
                _installBtn, _cancelBtn
            });
        }

        private async void OnInstallClick(object sender, EventArgs e)
        {
            if (_installed)
            {
                Close();
                return;
            }

            string targetDir = _dirBox.Text.Trim();
            if (string.IsNullOrEmpty(targetDir))
            {
                MessageBox.Show("Please choose an installation folder.", "Needle Setup",
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _installBtn.Enabled = false;
            _browseBtn.Enabled = false;
            _dirBox.Enabled = false;
            _pathCheck.Enabled = false;
            _cancelBtn.Enabled = false;

            bool addToPath = _pathCheck.Checked;

            try
            {
                await Task.Run(() => Program.InstallFiles(targetDir, addToPath, (pct, msg) =>
                {
                    BeginInvoke(new Action(() =>
                    {
                        _progressBar.Value = Math.Min(100, Math.Max(0, pct));
                        _statusLabel.Text = msg;
                    }));
                }));

                _installed = true;
                _installBtn.Text = "Finish";
                _installBtn.Enabled = true;
                _cancelBtn.Visible = false;
                _installBtn.Location = new Point(376, 228);
                _statusLabel.Text = "Installed! Open a new terminal and run: needle --help";
            }
            catch (Exception ex)
            {
                MessageBox.Show("Installation failed:\n" + ex.Message, "Needle Setup",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                _installBtn.Enabled = true;
                _browseBtn.Enabled = true;
                _dirBox.Enabled = true;
                _pathCheck.Enabled = true;
                _cancelBtn.Enabled = true;
            }
        }
    }
}
