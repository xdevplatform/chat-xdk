<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Internal;

use XDevPlatform\ChatXdk\ChatXdkException;
use XDevPlatform\ChatXdk\ErrorKind;

/**
 * Resolves and preloads the chat_xdk_ffi shared library.
 *
 * Search order:
 *   1. CHAT_XDK_LIB_PATH environment variable (library file path or directory)
 *   2. Installed/bundled native/<rid>/<lib> inside the package
 *   3. System dynamic linker search path
 *
 * @internal
 */
final class NativeLoader
{
    public const LIB_BASENAME = 'chat_xdk_ffi';
    public const FFI_SCOPE = 'chat_xdk';

    public static function detectRid(?string $osFamily = null, ?string $machine = null): ?string
    {
        $os = strtolower($osFamily ?? \PHP_OS_FAMILY);
        $arch = strtolower($machine ?? php_uname('m'));

        $isArm64 = str_contains($arch, 'aarch64') || str_contains($arch, 'arm64');
        $isX64 = str_contains($arch, 'x86_64') || str_contains($arch, 'amd64') || $arch === 'x64';

        if (str_contains($os, 'darwin') || str_contains($os, 'osx') || str_contains($os, 'mac')) {
            if ($isArm64) {
                return 'osx-arm64';
            }
            if ($isX64) {
                return 'osx-x64';
            }
            return null;
        }

        if (str_contains($os, 'linux')) {
            if ($isArm64) {
                return 'linux-arm64';
            }
            if ($isX64) {
                return 'linux-x64';
            }
            return null;
        }

        if (str_contains($os, 'win')) {
            if ($isX64) {
                return 'win-x64';
            }
            return null;
        }

        return null;
    }

    public static function libraryFileName(string $rid): string
    {
        return match ($rid) {
            'osx-arm64', 'osx-x64' => 'lib' . self::LIB_BASENAME . '.dylib',
            'linux-x64', 'linux-arm64' => 'lib' . self::LIB_BASENAME . '.so',
            'win-x64' => self::LIB_BASENAME . '.dll',
            default => throw new \InvalidArgumentException("Unsupported rid: {$rid}"),
        };
    }

    public static function packageRoot(): string
    {
        return dirname(__DIR__, 2);
    }

    public static function headerPath(): string
    {
        return self::packageRoot() . \DIRECTORY_SEPARATOR . 'resources' . \DIRECTORY_SEPARATOR . 'chat_xdk_ffi.h';
    }

    /**
     * @return list<string>
     */
    public static function candidatePaths(?string $envPath = null, ?string $rid = null): array
    {
        $candidates = [];
        $resolvedRid = $rid ?? self::detectRid();
        $fileName = $resolvedRid !== null ? self::libraryFileName($resolvedRid) : null;

        if ($envPath === null) {
            $envVal = getenv('CHAT_XDK_LIB_PATH');
            $envPath = is_string($envVal) && $envVal !== '' ? $envVal : null;
        }

        if ($envPath !== null && $envPath !== '') {
            if (is_dir($envPath)) {
                if ($fileName !== null) {
                    $candidates[] = rtrim($envPath, '/\\') . \DIRECTORY_SEPARATOR . $fileName;
                }
            } else {
                $candidates[] = $envPath;
            }
        }

        if ($resolvedRid !== null && $fileName !== null) {
            $bundled = self::packageRoot()
                . \DIRECTORY_SEPARATOR . 'native'
                . \DIRECTORY_SEPARATOR . $resolvedRid
                . \DIRECTORY_SEPARATOR . $fileName;
            if (is_file($bundled)) {
                $candidates[] = $bundled;
            }
        }

        if ($fileName !== null) {
            $candidates[] = $fileName;
        }

        return array_values(array_unique($candidates));
    }

    public static function resolveLibraryPath(?string $explicitPath = null): string
    {
        if ($explicitPath !== null && $explicitPath !== '') {
            if (is_dir($explicitPath)) {
                $rid = self::detectRid();
                if ($rid !== null) {
                    return rtrim($explicitPath, '/\\') . \DIRECTORY_SEPARATOR . self::libraryFileName($rid);
                }
            }
            return $explicitPath;
        }

        $candidates = self::candidatePaths();
        foreach ($candidates as $candidate) {
            if (is_file($candidate)) {
                $real = realpath($candidate);
                return $real !== false ? $real : $candidate;
            }
        }

        return $candidates[0] ?? 'lib' . self::LIB_BASENAME . '.so';
    }

    /**
     * Preload the chat_xdk_ffi C declarations into the `chat_xdk` FFI scope.
     *
     * Call this from your OPcache preload script (`opcache.preload`) so web
     * requests under PHP's default `ffi.enable=preload` can access the library
     * via `FFI::scope('chat_xdk')` without needing `ffi.enable=true`.
     */
    public static function preload(?string $libraryPath = null): \FFI
    {
        if (!class_exists(\FFI::class)) {
            throw new ChatXdkException(
                'The PHP ext-ffi extension is required for xdevplatform/chat-xdk.',
                ErrorKind::Internal,
            );
        }

        $libPath = self::resolveLibraryPath($libraryPath);
        $baseHeader = file_get_contents(self::headerPath());
        if ($baseHeader === false) {
            throw new ChatXdkException(
                'Unable to read C ABI header: ' . self::headerPath(),
                ErrorKind::Internal,
            );
        }

        $escapedLib = str_replace(['\\', '"'], ['\\\\', '\\"'], $libPath);
        $headerContent = "#define FFI_SCOPE \"" . self::FFI_SCOPE . "\"\n"
            . "#define FFI_LIB \"{$escapedLib}\"\n"
            . $baseHeader;

        $headerHash = substr(hash('sha256', $headerContent), 0, 16);
        $preloadHeader = sys_get_temp_dir() . \DIRECTORY_SEPARATOR . "chat_xdk_preload_{$headerHash}.h";

        if (!is_file($preloadHeader) || file_get_contents($preloadHeader) !== $headerContent) {
            $tmp = $preloadHeader . '.' . getmypid() . '.tmp';
            if (@file_put_contents($tmp, $headerContent) === false || !@rename($tmp, $preloadHeader)) {
                @unlink($tmp);
                throw new ChatXdkException(
                    "Unable to write FFI preload header to {$preloadHeader}",
                    ErrorKind::Internal,
                );
            }
        }

        return \FFI::load($preloadHeader);
    }
}
