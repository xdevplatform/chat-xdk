<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Internal;

use XDevPlatform\ChatXdk\ChatXdkException;
use XDevPlatform\ChatXdk\ErrorKind;
use XDevPlatform\ChatXdk\InvalidInputException;

/**
 * Low-level FFI bridge to the chat_xdk_ffi shared library.
 *
 * Supports both OPcache preload (`ffi.enable=preload`, via `FFI::scope('chat_xdk')`)
 * and direct loading (`FFI::cdef()`, in CLI or when `ffi.enable=true`).
 *
 * @internal
 */
final class Native
{
    public const EXPECTED_ABI_VERSION = 1;

    private static ?\FFI $ffi = null;

    public static function ffi(): \FFI
    {
        if (self::$ffi !== null) {
            return self::$ffi;
        }

        if (!class_exists(\FFI::class)) {
            throw new ChatXdkException(
                'The PHP ext-ffi extension is required for xdevplatform/chat-xdk.',
                ErrorKind::Internal,
            );
        }

        $loaded = null;

        // 1. Prefer preloaded OPcache scope (works in PHP-FPM under default ffi.enable=preload).
        try {
            $loaded = \FFI::scope(NativeLoader::FFI_SCOPE);
        } catch (\FFI\Exception) {
            $loaded = null;
        }

        // 2. Fall back to dynamic FFI::cdef (works in CLI and when ffi.enable=true).
        if ($loaded === null) {
            $cdef = file_get_contents(NativeLoader::headerPath());
            if ($cdef === false) {
                throw new ChatXdkException(
                    'Unable to read C ABI header: ' . NativeLoader::headerPath(),
                    ErrorKind::Internal,
                );
            }

            $candidates = NativeLoader::candidatePaths();
            $lastError = null;
            foreach ($candidates as $candidate) {
                try {
                    $loaded = \FFI::cdef($cdef, $candidate);
                    break;
                } catch (\FFI\Exception $e) {
                    $lastError = $e;
                    if (str_contains($e->getMessage(), 'restricted by "ffi.enable"')) {
                        throw new ChatXdkException(
                            'FFI::cdef is disabled by php.ini (ffi.enable=preload). '
                            . 'Configure opcache.preload with vendor/xdevplatform/chat-xdk/crates/php/preload.php '
                            . 'or set ffi.enable=true.',
                            ErrorKind::Internal,
                            null,
                            $e,
                        );
                    }
                }
            }

            if ($loaded === null) {
                $tried = implode(', ', $candidates);
                $msg = "Unable to load chat_xdk_ffi shared library (tried: {$tried}). "
                    . 'Run vendor/bin/chat-xdk-install-native or set CHAT_XDK_LIB_PATH.';
                if ($lastError !== null) {
                    $msg .= ' Last error: ' . $lastError->getMessage();
                }
                throw new ChatXdkException($msg, ErrorKind::Internal, null, $lastError);
            }
        }

        $abi = (int) $loaded->chat_xdk_abi_version();
        if ($abi !== self::EXPECTED_ABI_VERSION) {
            throw new ChatXdkException(
                sprintf(
                    'chat_xdk_ffi ABI version mismatch: expected %d, got %d',
                    self::EXPECTED_ABI_VERSION,
                    $abi,
                ),
                ErrorKind::Internal,
            );
        }

        self::$ffi = $loaded;
        return self::$ffi;
    }

    /**
     * Consume an FfiResult struct, zeroizing and freeing both native strings.
     * Throws the matching ChatXdkException subclass on error.
     */
    public static function consume(\FFI\CData $result): string
    {
        $ffi = self::ffi();
        $dataPtr = $result->data;
        $errorPtr = $result->error;

        $data = null;
        $error = null;
        try {
            if ($dataPtr !== null && !\FFI::isNull($dataPtr)) {
                $data = \FFI::string($dataPtr);
            }
            if ($errorPtr !== null && !\FFI::isNull($errorPtr)) {
                $error = \FFI::string($errorPtr);
            }
        } finally {
            if ($dataPtr !== null && !\FFI::isNull($dataPtr)) {
                $ffi->chat_xdk_free_string($dataPtr);
            }
            if ($errorPtr !== null && !\FFI::isNull($errorPtr)) {
                $ffi->chat_xdk_free_string($errorPtr);
            }
        }

        if ($error !== null) {
            throw ChatXdkException::fromDocument($error);
        }

        return $data ?? '';
    }

    public static function consumeBool(\FFI\CData $result): bool
    {
        return self::consume($result) === 'true';
    }

    /**
     * Validate a UTF-8 C string argument before passing across FFI.
     */
    public static function cstr(string $str): string
    {
        if (str_contains($str, "\0")) {
            throw new InvalidInputException('String argument contains NUL byte');
        }
        return $str;
    }

    /**
     * Execute $fn(?CData $ptr, int $len) with a binary byte buffer copied into
     * native memory. When $wipe is true, zeroizes the native buffer before return.
     *
     * @template T
     * @param callable(?\FFI\CData, int): T $fn
     * @return T
     */
    public static function withBytes(string $bytes, callable $fn, bool $wipe = false): mixed
    {
        $len = strlen($bytes);
        if ($len === 0) {
            return $fn(null, 0);
        }

        // Allocate through the loaded handle: PHP 8.3 deprecates the static FFI::new().
        $buf = self::ffi()->new("uint8_t[{$len}]");
        \FFI::memcpy($buf, $bytes, $len);
        try {
            return $fn($buf, $len);
        } finally {
            if ($wipe) {
                \FFI::memset($buf, 0, $len);
            }
        }
    }

    public static function b64Encode(string $bytes): string
    {
        return base64_encode($bytes);
    }

    public static function b64Decode(string $str): string
    {
        $pad = (4 - (strlen($str) % 4)) % 4;
        $padded = $pad === 0 ? $str : $str . str_repeat('=', $pad);
        $decoded = base64_decode($padded, true);
        if ($decoded === false) {
            throw new InvalidInputException('Invalid base64');
        }
        return $decoded;
    }

    /**
     * Encode an array/object to UTF-8 JSON for the FFI boundary.
     */
    public static function jsonEncode(mixed $value): string
    {
        try {
            return json_encode($value, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE);
        } catch (\JsonException $e) {
            throw new InvalidInputException('Failed to encode params JSON: ' . $e->getMessage(), ErrorKind::InvalidInput, null, $e);
        }
    }

    /**
     * Decode a JSON string returned by the FFI boundary.
     */
    public static function jsonDecode(string $json): mixed
    {
        try {
            return json_decode($json, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new ChatXdkException('Failed to decode native JSON: ' . $e->getMessage(), ErrorKind::Internal, null, $e);
        }
    }
}
