// Tests for the netstandard2.0 (.NET Framework) native library loader logic
// and public API surface cleanliness across target frameworks.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using Xunit;

namespace ChatXdk.Tests
{
    public class NativeLibraryLoaderTests
    {
        [Theory]
        [InlineData(Architecture.X64, 8, "win-x64")]
        [InlineData(Architecture.X86, 4, "win-x86")]
        [InlineData(Architecture.X64, 4, "win-x86")]
        [InlineData(Architecture.Arm64, 8, "win-arm64")]
        public void GetWindowsRid_MatchesProcessArchitectureAndBitness(
            Architecture arch, int pointerSize, string expectedRid)
        {
            Assert.Equal(expectedRid, NativeLibraryLoader.GetWindowsRid(arch, pointerSize));
        }

        [Fact]
        public void CollectSearchDirectories_PrefersEnvThenRelativeSearchPathThenBaseThenAssembly_AndDeduplicates()
        {
            var dirs = NativeLibraryLoader.CollectSearchDirectories(
                envLibPath: @"C:\custom\native\",
                relativeSearchPath: @"C:\site\bin;C:\site\bin2",
                baseDirectory: @"C:\site\",
                assemblyDirectory: @"C:\site\bin",
                assemblyCodeBaseDirectory: @"C:\orig\bin");

            Assert.Equal(
                new[]
                {
                    @"C:\custom\native",
                    @"C:\site\bin",
                    @"C:\site\bin2",
                    @"C:\site",
                    @"C:\orig\bin",
                },
                dirs);
        }

        [Fact]
        public void BuildCandidatePaths_PrefersRidNativeFolderBeforeArchAndFlatDll()
        {
            var baseDirs = new[] { "/app/bin" };
            var candidates = NativeLibraryLoader.BuildCandidatePaths("win-x86", null, baseDirs);

            Assert.Equal(
                new[]
                {
                    Path.Combine("/app/bin", "runtimes", "win-x86", "native", "chat_xdk_ffi.dll"),
                    Path.Combine("/app/bin", "x86", "chat_xdk_ffi.dll"),
                    Path.Combine("/app/bin", "chat_xdk_ffi.dll"),
                },
                candidates);
        }

        [Fact]
        public void BuildCandidatePaths_SupportsDirectDllPathInEnvVar()
        {
            var candidates = NativeLibraryLoader.BuildCandidatePaths(
                "win-x64",
                @"C:\override\chat_xdk_ffi.dll",
                new[] { @"C:\app" });

            Assert.Equal(@"C:\override\chat_xdk_ffi.dll", candidates[0]);
            Assert.Contains(
                Path.Combine(@"C:\app", "runtimes", "win-x64", "native", "chat_xdk_ffi.dll"),
                candidates);
        }

        [Fact]
        public void FormatLoadError_ExplainsArchitectureMismatchAndMissingVcRuntime()
        {
            var mismatch = NativeLibraryLoader.FormatLoadError(
                "win-x86",
                new[] { @"C:\app\runtimes\win-x86\native\chat_xdk_ffi.dll" },
                new[] { (@"C:\app\chat_xdk_ffi.dll", 193) },
                fallbackError: 126);

            Assert.Contains("win-x86", mismatch);
            Assert.Contains("32-bit", mismatch);
            Assert.Contains("Win32 error 193", mismatch);
            Assert.Contains("Prefer 32-bit", mismatch);
            Assert.Contains("XDevPlatform.ChatXdk.targets", mismatch);

            var missingDep = NativeLibraryLoader.FormatLoadError(
                "win-x64",
                new[] { @"C:\app\runtimes\win-x64\native\chat_xdk_ffi.dll" },
                new[] { (@"C:\app\runtimes\win-x64\native\chat_xdk_ffi.dll", 126) },
                fallbackError: 126);

            Assert.Contains("win-x64", missingDep);
            Assert.Contains("64-bit", missingDep);
            Assert.Contains("Win32 error 126", missingDep);
            Assert.Contains("Visual C++", missingDep);
        }

        [Fact]
        public void PublicApiSurface_ExposesNoInternalPolyfillsOrLoaderTypes()
        {
            var exportedNames = typeof(Chat).Assembly
                .GetExportedTypes()
                .Select(t => t.FullName!)
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();

            Assert.All(exportedNames, name => Assert.StartsWith("ChatXdk.", name, StringComparison.Ordinal));
            Assert.DoesNotContain(exportedNames, name => name.IndexOf("Compat", StringComparison.Ordinal) >= 0);
            Assert.DoesNotContain(exportedNames, name => name.IndexOf("NativeLibraryLoader", StringComparison.Ordinal) >= 0);
            Assert.DoesNotContain(exportedNames, name => name.IndexOf("NativeMethods", StringComparison.Ordinal) >= 0);
            Assert.DoesNotContain(exportedNames, name => name.IndexOf("IsExternalInit", StringComparison.Ordinal) >= 0);
            Assert.DoesNotContain(exportedNames, name => name.IndexOf("RequiredMember", StringComparison.Ordinal) >= 0);
        }
    }
}
