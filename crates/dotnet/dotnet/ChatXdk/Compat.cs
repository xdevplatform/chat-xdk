// Internal compatibility shims for netstandard2.0 (.NET Framework 4.7.2+).
// On net8.0 every helper delegates straight to the built-in BCL implementation
// and none of the compiler-attribute polyfills are compiled.

using System;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace ChatXdk
{
    internal static unsafe class Compat
    {
        internal static void ThrowIfNull(
            [NotNull] object? argument,
            [CallerArgumentExpression(nameof(argument))] string? paramName = null)
        {
#if NETSTANDARD2_0
            if (argument is null)
                throw new ArgumentNullException(paramName);
#else
            ArgumentNullException.ThrowIfNull(argument, paramName);
#endif
        }

        internal static string PtrToStringUtf8(byte* ptr)
        {
#if NETSTANDARD2_0
            if (ptr == null)
                return "";
            int len = 0;
            while (ptr[len] != 0)
                len = checked(len + 1);
            if (len == 0)
                return "";
            return Encoding.UTF8.GetString(ptr, len);
#else
            return Marshal.PtrToStringUTF8((IntPtr)ptr) ?? "";
#endif
        }
    }
}

#if NETSTANDARD2_0
namespace System.Runtime.CompilerServices
{
    internal static class IsExternalInit
    {
    }

    [AttributeUsage(
        AttributeTargets.Class | AttributeTargets.Struct | AttributeTargets.Field | AttributeTargets.Property,
        AllowMultiple = false,
        Inherited = false)]
    internal sealed class RequiredMemberAttribute : Attribute
    {
    }

    [AttributeUsage(AttributeTargets.All, AllowMultiple = true, Inherited = false)]
    internal sealed class CompilerFeatureRequiredAttribute : Attribute
    {
        public CompilerFeatureRequiredAttribute(string featureName)
        {
            FeatureName = featureName;
        }

        public string FeatureName { get; }
        public bool IsOptional { get; init; }

        public const string RefStructs = nameof(RefStructs);
        public const string RequiredMembers = nameof(RequiredMembers);
    }

    [AttributeUsage(AttributeTargets.Parameter, AllowMultiple = false, Inherited = false)]
    internal sealed class CallerArgumentExpressionAttribute : Attribute
    {
        public CallerArgumentExpressionAttribute(string parameterName)
        {
            ParameterName = parameterName;
        }

        public string ParameterName { get; }
    }
}

namespace System.Diagnostics.CodeAnalysis
{
    [AttributeUsage(
        AttributeTargets.Field | AttributeTargets.Parameter | AttributeTargets.Property | AttributeTargets.ReturnValue,
        Inherited = false)]
    internal sealed class NotNullAttribute : Attribute
    {
    }
}
#endif
