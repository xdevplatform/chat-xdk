// Test-only compatibility helpers so the full xUnit suite compiles and runs on
// both net8.0 and net472 (.NET Framework 4.7.2).

using System;
using System.Security.Cryptography;
using System.Text;

namespace ChatXdk.Tests
{
    internal static class TestCompat
    {
        internal static readonly Encoding Latin1 = Encoding.GetEncoding(28591);

        internal static byte[] Slice(byte[] data, int start, int length)
        {
            var copy = new byte[length];
            Buffer.BlockCopy(data, start, copy, 0, length);
            return copy;
        }

        internal static byte[] Sha256(byte[] data)
        {
            using var sha = SHA256.Create();
            return sha.ComputeHash(data);
        }
    }
}

#if NETFRAMEWORK
namespace System.Runtime.CompilerServices
{
    [AttributeUsage(AttributeTargets.Method, Inherited = false)]
    internal sealed class ModuleInitializerAttribute : Attribute
    {
    }
}
#endif
