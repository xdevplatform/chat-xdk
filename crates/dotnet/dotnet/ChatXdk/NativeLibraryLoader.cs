// Native library pre-loader for netstandard2.0 (.NET Framework 4.7.2+).
//
// .NET 8+ resolves [DllImport("chat_xdk_ffi")] from runtimes/<rid>/native/
// automatically via CoreCLR's native probing. .NET Framework does not probe
// runtimes/<rid>/native/ and has no NativeLibrary API, so on netstandard2.0
// NativeMethods' static constructor pre-loads chat_xdk_ffi.dll for the running
// process architecture (win-x64 or win-x86, including AnyCPU with or without
// "Prefer 32-bit" and shadow-copied AppDomains such as IIS / ASP.NET).
// Once loaded by full path, subsequent [DllImport("chat_xdk_ffi")] calls bind
// directly to the loaded module in memory.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ChatXdk
{
#if NETSTANDARD2_0
    internal static unsafe partial class NativeMethods
    {
        static NativeMethods() => NativeLibraryLoader.EnsureLoaded();
    }
#endif

    internal static class NativeLibraryLoader
    {
        private const string WindowsDllName = "chat_xdk_ffi.dll";
        private const uint LoadWithAlteredSearchPath = 0x00000008;
        private const int ErrorModNotFound = 126;
        private const int ErrorBadExeFormat = 193;

        private static readonly object LoadLock = new();
        private static bool _loaded;

        internal static void EnsureLoaded()
        {
            if (_loaded)
                return;

            lock (LoadLock)
            {
                if (_loaded)
                    return;

                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    LoadWindowsNativeLibrary();

                _loaded = true;
            }
        }

        private static void LoadWindowsNativeLibrary()
        {
            // Respect a copy of chat_xdk_ffi.dll that the host already loaded.
            if (GetModuleHandleW(WindowsDllName) != IntPtr.Zero)
                return;

            var rid = GetWindowsRid(RuntimeInformation.ProcessArchitecture, IntPtr.Size);
            var envPath = Environment.GetEnvironmentVariable("CHAT_XDK_LIB_PATH");
            var baseDirs = CollectSearchDirectories(
                envPath,
                AppDomain.CurrentDomain.RelativeSearchPath,
                AppContext.BaseDirectory,
                GetAssemblyDirectory(),
                GetAssemblyCodeBaseDirectory());
            var candidates = BuildCandidatePaths(rid, envPath, baseDirs);

            var failures = new List<(string Path, int ErrorCode)>();
            foreach (var candidate in candidates)
            {
                if (!File.Exists(candidate))
                    continue;

                var handle = LoadLibraryExW(candidate, IntPtr.Zero, LoadWithAlteredSearchPath);
                if (handle != IntPtr.Zero)
                    return;

                failures.Add((candidate, Marshal.GetLastWin32Error()));
            }

            // Fall back to the standard Windows DLL search order (PATH, System32, etc.).
            if (LoadLibraryW(WindowsDllName) != IntPtr.Zero)
                return;

            var fallbackError = Marshal.GetLastWin32Error();
            throw new DllNotFoundException(FormatLoadError(rid, candidates, failures, fallbackError));
        }

        internal static string GetWindowsRid(Architecture processArchitecture, int pointerSize)
        {
            if (processArchitecture == Architecture.Arm64)
                return "win-arm64";
            if (processArchitecture == Architecture.X86 || pointerSize == 4)
                return "win-x86";
            return "win-x64";
        }

        internal static string GetArchFolder(string rid) => rid switch
        {
            "win-x86" => "x86",
            "win-arm64" => "arm64",
            _ => "x64",
        };

        internal static IReadOnlyList<string> CollectSearchDirectories(
            string? envLibPath,
            string? relativeSearchPath,
            string? baseDirectory,
            string? assemblyDirectory,
            string? assemblyCodeBaseDirectory)
        {
            var dirs = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddDir(string? path)
            {
                if (string.IsNullOrWhiteSpace(path))
                    return;
                var trimmed = path!.Trim().TrimEnd('\\', '/');
                if (trimmed.Length > 0 && seen.Add(trimmed))
                    dirs.Add(trimmed);
            }

            if (!string.IsNullOrWhiteSpace(envLibPath) && !envLibPath!.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                AddDir(envLibPath);

            if (!string.IsNullOrWhiteSpace(relativeSearchPath))
            {
                foreach (var part in relativeSearchPath!.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                    AddDir(part);
            }

            AddDir(baseDirectory);
            AddDir(assemblyDirectory);
            AddDir(assemblyCodeBaseDirectory);

            return dirs;
        }

        internal static IReadOnlyList<string> BuildCandidatePaths(
            string rid,
            string? envLibPath,
            IReadOnlyList<string> baseDirectories)
        {
            var candidates = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddCandidate(string path)
            {
                if (seen.Add(path))
                    candidates.Add(path);
            }

            if (!string.IsNullOrWhiteSpace(envLibPath) && envLibPath!.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                AddCandidate(envLibPath.Trim());

            var archFolder = GetArchFolder(rid);
            foreach (var dir in baseDirectories)
            {
                AddCandidate(Path.Combine(dir, "runtimes", rid, "native", WindowsDllName));
                AddCandidate(Path.Combine(dir, archFolder, WindowsDllName));
                AddCandidate(Path.Combine(dir, WindowsDllName));
            }

            return candidates;
        }

        internal static string FormatLoadError(
            string rid,
            IReadOnlyList<string> candidates,
            IReadOnlyList<(string Path, int ErrorCode)> failures,
            int fallbackError)
        {
            var sb = new StringBuilder();
            sb.Append($"Failed to load native library '{WindowsDllName}' for {rid} ");
            sb.Append($"({(rid == "win-x86" ? "32-bit" : "64-bit")} process). ");

            if (failures.Count > 0)
            {
                sb.Append("Found candidate file(s) that could not be loaded: ");
                for (var i = 0; i < failures.Count; i++)
                {
                    if (i > 0) sb.Append("; ");
                    var f = failures[i];
                    sb.Append($"'{f.Path}' (Win32 error {f.ErrorCode}");
                    if (f.ErrorCode == ErrorBadExeFormat)
                        sb.Append(": architecture mismatch — ensure the DLL matches the process bitness; for AnyCPU projects with 'Prefer 32-bit', win-x86 is required");
                    else if (f.ErrorCode == ErrorModNotFound)
                        sb.Append(": a dependent native DLL is missing — ensure the Microsoft Visual C++ 2015-2022 Redistributable matching this process architecture is installed");
                    sb.Append(')');
                }
                sb.Append(". ");
            }
            else
            {
                sb.Append($"Default Windows DLL search failed (Win32 error {fallbackError}). ");
            }

            if (candidates.Count > 0)
            {
                sb.Append("Searched: ");
                sb.Append(string.Join(", ", candidates));
                sb.Append(". ");
            }

            sb.Append($"Ensure runtimes/{rid}/native/{WindowsDllName} is copied to the application output directory ");
            sb.Append("(imported automatically by XDevPlatform.ChatXdk.targets on .NET Framework), or place it on PATH or CHAT_XDK_LIB_PATH.");
            return sb.ToString();
        }

        private static string? GetAssemblyDirectory()
        {
            var location = typeof(NativeLibraryLoader).Assembly.Location;
            return string.IsNullOrEmpty(location) ? null : Path.GetDirectoryName(location);
        }

        private static string? GetAssemblyCodeBaseDirectory()
        {
#if NETSTANDARD2_0
            try
            {
                var codeBase = typeof(NativeLibraryLoader).Assembly.CodeBase;
                if (string.IsNullOrEmpty(codeBase))
                    return null;
                var uri = new Uri(codeBase);
                return uri.IsFile ? Path.GetDirectoryName(uri.LocalPath) : null;
            }
            catch (Exception)
            {
                return null;
            }
#else
            return null;
#endif
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryW(string lpLibFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);
    }
}
