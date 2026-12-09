<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Internal;

/**
 * Cross-request cache for feature-switch answers in PHP-FPM / CGI / CLI.
 *
 * Prefers APCu shared memory when `ext-apcu` is loaded and enabled; falls back
 * to atomic per-URL JSON files in `sys_get_temp_dir()`. Never throws on cache
 * I/O failures (degrades safely to fail-closed fetch).
 *
 * @internal
 */
final class FeatureCache
{
    private const APCU_PREFIX = 'chat_xdk_features:';

    private static ?string $fileCacheDirOverride = null;
    private static bool $forceFileBackend = false;

    /**
     * @internal Tests only.
     */
    public static function setTestConfig(?string $dir = null, bool $forceFileBackend = false): void
    {
        self::$fileCacheDirOverride = $dir;
        self::$forceFileBackend = $forceFileBackend;
    }

    /**
     * @return array{status: int, body: string, expires_at: float}|null
     */
    public static function get(string $url, float $now): ?array
    {
        $entry = self::useApcu() ? self::apcuGet($url) : self::fileGet($url);
        if ($entry === null) {
            return null;
        }
        if ($now >= $entry['expires_at']) {
            return null;
        }
        return $entry;
    }

    public static function put(string $url, int $status, string $body, float $expiresAt, float $now): void
    {
        $ttlSec = max(1, (int) ceil($expiresAt - $now));
        $entry = [
            'status' => $status,
            'body' => base64_encode($body),
            'expires_at' => $expiresAt,
        ];

        if (self::useApcu()) {
            self::apcuPut($url, $entry, $ttlSec);
        } else {
            self::filePut($url, $entry);
        }
    }

    public static function delete(string $url): void
    {
        if (self::useApcu()) {
            @\apcu_delete(self::apcuKey($url));
        } else {
            $path = self::filePath($url);
            if (is_file($path)) {
                @unlink($path);
            }
        }
    }

    public static function isUsingApcu(): bool
    {
        return self::useApcu();
    }

    private static function useApcu(): bool
    {
        if (self::$forceFileBackend || self::$fileCacheDirOverride !== null) {
            return false;
        }
        return function_exists('apcu_fetch')
            && function_exists('apcu_store')
            && function_exists('apcu_enabled')
            && \apcu_enabled();
    }

    private static function apcuKey(string $url): string
    {
        return self::APCU_PREFIX . hash('sha256', $url);
    }

    /**
     * @return array{status: int, body: string, expires_at: float}|null
     */
    private static function apcuGet(string $url): ?array
    {
        $ok = false;
        $raw = @\apcu_fetch(self::apcuKey($url), $ok);
        if (!$ok || !is_array($raw)) {
            return null;
        }
        return self::decodeEntry($raw);
    }

    /**
     * @param array{status: int, body: string, expires_at: float} $entry
     */
    private static function apcuPut(string $url, array $entry, int $ttlSec): void
    {
        @\apcu_store(self::apcuKey($url), $entry, $ttlSec);
    }

    private static function cacheDir(): string
    {
        if (self::$fileCacheDirOverride !== null) {
            return self::$fileCacheDirOverride;
        }
        $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : 'default';
        return rtrim(sys_get_temp_dir(), '/\\') . \DIRECTORY_SEPARATOR . "chat-xdk-features-{$uid}";
    }

    private static function filePath(string $url): string
    {
        return self::cacheDir() . \DIRECTORY_SEPARATOR . hash('sha256', $url) . '.json';
    }

    /**
     * @return array{status: int, body: string, expires_at: float}|null
     */
    private static function fileGet(string $url): ?array
    {
        $path = self::filePath($url);
        if (!is_file($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return null;
        }
        return self::decodeEntry($decoded);
    }

    /**
     * @param array{status: int, body: string, expires_at: float} $entry
     */
    private static function filePut(string $url, array $entry): void
    {
        $dir = self::cacheDir();
        if (!is_dir($dir) && !@mkdir($dir, 0700, true) && !is_dir($dir)) {
            return;
        }
        $path = self::filePath($url);
        $json = json_encode($entry);
        if (!is_string($json)) {
            return;
        }
        $tmp = $path . '.' . getmypid() . '.' . bin2hex(random_bytes(4)) . '.tmp';
        if (@file_put_contents($tmp, $json, \LOCK_EX) !== false) {
            @chmod($tmp, 0600);
            if (!@rename($tmp, $path)) {
                @unlink($tmp);
            }
        } else {
            @unlink($tmp);
        }
    }

    /**
     * @param array<mixed, mixed> $raw
     * @return array{status: int, body: string, expires_at: float}|null
     */
    private static function decodeEntry(array $raw): ?array
    {
        if (!isset($raw['status'], $raw['body'], $raw['expires_at'])) {
            return null;
        }
        if (!is_int($raw['status']) || !is_string($raw['body']) || (!is_float($raw['expires_at']) && !is_int($raw['expires_at']))) {
            return null;
        }
        $body = base64_decode($raw['body'], true);
        if ($body === false) {
            return null;
        }
        return [
            'status' => $raw['status'],
            'body' => $body,
            'expires_at' => (float) $raw['expires_at'],
        ];
    }
}
