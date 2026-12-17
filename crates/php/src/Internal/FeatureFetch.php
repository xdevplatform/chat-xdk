<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Internal;

/**
 * Drives the Rust core's feature-switch state machine without background threads.
 *
 * PHP-FPM handles requests sequentially with shared-nothing PHP state, so
 * answers (and failure backoff windows) are cached across requests in APCu
 * (or an atomic file cache fallback) and fed directly back to the core's own
 * `chat_xdk_internal_feature_*` policy/validation functions.
 *
 * Fail-closed: any cache error, transport error, timeout, non-200 status,
 * oversized body (>64 KiB), or malformed JSON leaves every switch off (v0 send)
 * and never blocks or fails an SDK call.
 *
 * @internal
 */
final class FeatureFetch
{
    /**
     * Pending delayed refreshes/retries scheduled in the current process:
     * url => ['id' => int, 'url' => string, 'timeout_ms' => int, 'max_bytes' => int, 'due_at' => float]
     *
     * @var array<string, array{id: int, url: string, timeout_ms: int, max_bytes: int, due_at: float}>
     */
    private static array $pending = [];

    /**
     * Start or synchronize a chat's feature switches for its current identity.
     * Never throws.
     */
    public static function start(\FFI\CData $chatHandle): void
    {
        try {
            $json = Native::consume(Native::ffi()->chat_xdk_internal_feature_start($chatHandle));
            if ($json === '') {
                self::runDuePending();
                return;
            }
            $fetch = self::decodeFetch($json);
            if ($fetch === null) {
                return;
            }
            self::handleFetch($fetch);
        } catch (\Throwable) {
            // Feature switches never fail or block SDK calls.
        }
    }

    /**
     * Run any due refresh/retry in long-lived PHP processes (CLI workers/daemons).
     * Never throws.
     */
    public static function maybeRefresh(): void
    {
        try {
            self::runDuePending();
        } catch (\Throwable) {
            // Feature switches never fail or block SDK calls.
        }
    }

    /**
     * Configure a chat's feature-switch endpoint and timings (tests only).
     */
    public static function configure(\FFI\CData $chatHandle, string $endpoint, int $timeoutMs, int $refreshMs): void
    {
        Native::consume(
            Native::ffi()->chat_xdk_internal_feature_configure(
                $chatHandle,
                Native::cstr($endpoint),
                $timeoutMs,
                $refreshMs,
            )
        );
    }

    /**
     * Set the default feature-switch endpoint for new chats (tests only).
     */
    public static function setDefaultEndpoint(?string $endpoint): void
    {
        Native::consume(
            Native::ffi()->chat_xdk_internal_feature_set_default_endpoint(
                $endpoint === null ? null : Native::cstr($endpoint),
            )
        );
    }

    /**
     * Clear in-process pending schedule (tests only).
     */
    public static function resetPending(): void
    {
        self::$pending = [];
    }

    /**
     * @param array{id: int, url: string, timeout_ms: int, max_bytes: int, delay_ms: int} $fetch
     */
    private static function handleFetch(array $fetch): void
    {
        $now = microtime(true);
        if ($fetch['delay_ms'] > 0) {
            self::$pending[$fetch['url']] = [
                'id' => $fetch['id'],
                'url' => $fetch['url'],
                'timeout_ms' => $fetch['timeout_ms'],
                'max_bytes' => $fetch['max_bytes'],
                'due_at' => $now + ($fetch['delay_ms'] / 1000.0),
            ];
            return;
        }

        self::executeFetch($fetch, $now);
    }

    private static function runDuePending(): void
    {
        if (self::$pending === []) {
            return;
        }
        $now = microtime(true);
        foreach (array_keys(self::$pending) as $url) {
            if (!isset(self::$pending[$url])) {
                continue;
            }
            $entry = self::$pending[$url];
            if ($now < $entry['due_at']) {
                continue;
            }
            unset(self::$pending[$url]);
            self::executeFetch([
                'id' => $entry['id'],
                'url' => $entry['url'],
                'timeout_ms' => $entry['timeout_ms'],
                'max_bytes' => $entry['max_bytes'],
                'delay_ms' => 0,
            ], $now);
        }
    }

    /**
     * @param array{id: int, url: string, timeout_ms: int, max_bytes: int, delay_ms: int} $fetch
     */
    private static function executeFetch(array $fetch, float $now): void
    {
        $url = $fetch['url'];
        $cached = FeatureCache::get($url, $now);

        if ($cached !== null) {
            $status = $cached['status'];
            $body = $cached['body'];
            $fromCache = true;
            $remainingMs = max(1, (int) round(($cached['expires_at'] - $now) * 1000.0));
        } else {
            $answer = FeatureHttp::get($url, $fetch['timeout_ms'], $fetch['max_bytes']);
            $status = $answer['status'];
            $body = $answer['body'];
            $fromCache = false;
            $remainingMs = 0;
        }

        $nextJson = Native::withBytes(
            $body,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_internal_feature_complete($fetch['id'], $status, $ptr, $len)
            ),
        );

        $after = microtime(true);
        $next = $nextJson !== '' ? self::decodeFetch($nextJson) : null;

        if (!$fromCache) {
            // Core decides whether the response was valid or failed and sets
            // next.delay_ms accordingly (refresh_ms on success, retry backoff
            // on failure). Cache for that exact window so PHP-FPM workers share
            // both valid answers and failure backoffs without re-implementing
            // core policy.
            $cacheDelayMs = $next !== null ? $next['delay_ms'] : 300_000;
            if ($cacheDelayMs > 0) {
                $cacheStatus = $status;
                $cacheBody = $body;
                // Avoid storing oversized or error bodies in APCu/file cache.
                if ($cacheStatus !== 200 || strlen($cacheBody) > $fetch['max_bytes']) {
                    $cacheStatus = 0;
                    $cacheBody = '';
                }
                FeatureCache::put(
                    $url,
                    $cacheStatus,
                    $cacheBody,
                    $after + ($cacheDelayMs / 1000.0),
                    $after,
                );
            }
        }

        if ($next !== null) {
            $dueDelayMs = $fromCache && $remainingMs > 0 ? min($next['delay_ms'], $remainingMs) : $next['delay_ms'];
            self::$pending[$url] = [
                'id' => $next['id'],
                'url' => $next['url'],
                'timeout_ms' => $next['timeout_ms'],
                'max_bytes' => $next['max_bytes'],
                'due_at' => $after + ($dueDelayMs / 1000.0),
            ];
        }
    }

    /**
     * @return array{id: int, url: string, timeout_ms: int, max_bytes: int, delay_ms: int}|null
     */
    private static function decodeFetch(string $json): ?array
    {
        $decoded = json_decode($json, true);
        if (!is_array($decoded) || !isset($decoded['id'], $decoded['url'], $decoded['timeout_ms'], $decoded['max_bytes'])) {
            return null;
        }
        return [
            'id' => (int) $decoded['id'],
            'url' => (string) $decoded['url'],
            'timeout_ms' => (int) $decoded['timeout_ms'],
            'max_bytes' => (int) $decoded['max_bytes'],
            'delay_ms' => (int) ($decoded['delay_ms'] ?? 0),
        ];
    }
}
