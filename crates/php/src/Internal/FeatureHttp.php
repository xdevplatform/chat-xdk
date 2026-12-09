<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Internal;

/**
 * Anonymous, strictly bounded HTTP GET for feature switches (GET /2/chat/features).
 *
 * Sends no credentials or cookies, follows no redirects, enforces a strict total
 * timeout and `max_bytes + 1` body cap, and honors HTTP(S)_PROXY / ALL_PROXY /
 * NO_PROXY. Never throws — returns status 0 and empty body on any transport error.
 *
 * @internal
 */
final class FeatureHttp
{
    /**
     * @return array{status: int, body: string}
     */
    public static function get(string $url, int $timeoutMs, int $maxBytes): array
    {
        $parts = parse_url($url);
        if (!is_array($parts)) {
            return ['status' => 0, 'body' => ''];
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'http' && $scheme !== 'https') {
            return ['status' => 0, 'body' => ''];
        }
        if (empty($parts['host'])) {
            return ['status' => 0, 'body' => ''];
        }

        if (function_exists('curl_init')) {
            return self::getWithCurl($url, $timeoutMs, $maxBytes);
        }

        return self::getWithStreams($url, $timeoutMs, $maxBytes);
    }

    /**
     * @return array{status: int, body: string}
     */
    private static function getWithCurl(string $url, int $timeoutMs, int $maxBytes): array
    {
        $ch = @curl_init($url);
        if ($ch === false) {
            return ['status' => 0, 'body' => ''];
        }

        $limit = $maxBytes + 1;
        $body = '';
        $overflowed = false;

        $timeout = max(1, $timeoutMs);

        curl_setopt_array($ch, [
            \CURLOPT_HTTPGET => true,
            \CURLOPT_FOLLOWLOCATION => false,
            \CURLOPT_MAXREDIRS => 0,
            \CURLOPT_NOSIGNAL => true,
            \CURLOPT_CONNECTTIMEOUT_MS => $timeout,
            \CURLOPT_TIMEOUT_MS => $timeout,
            \CURLOPT_PROTOCOLS => \CURLPROTO_HTTP | \CURLPROTO_HTTPS,
            \CURLOPT_HTTPHEADER => [
                'Accept: application/json',
                'Accept-Encoding: identity',
                'Connection: close',
            ],
            \CURLOPT_COOKIE => '',
            \CURLOPT_COOKIESESSION => true,
            \CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, &$overflowed, $limit): int {
                $remaining = $limit - strlen($body);
                if ($remaining <= 0) {
                    $overflowed = true;
                    return 0;
                }
                if (strlen($chunk) >= $remaining) {
                    $body .= substr($chunk, 0, $remaining);
                    if (strlen($body) >= $limit) {
                        $overflowed = true;
                        return 0;
                    }
                    return strlen($chunk);
                }
                $body .= $chunk;
                return strlen($chunk);
            },
        ]);

        $ok = @curl_exec($ch);
        $status = (int) curl_getinfo($ch, \CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        if ($ok === false && !$overflowed) {
            return ['status' => 0, 'body' => ''];
        }

        return ['status' => $status, 'body' => $body];
    }

    /**
     * Fallback when ext-curl is not installed.
     *
     * @return array{status: int, body: string}
     */
    private static function getWithStreams(string $url, int $timeoutMs, int $maxBytes): array
    {
        $timeoutSec = max(0.05, $timeoutMs / 1000.0);
        $deadline = microtime(true) + $timeoutSec;

        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'protocol_version' => 1.1,
                'follow_location' => 0,
                'max_redirects' => 0,
                'ignore_errors' => true,
                'timeout' => $timeoutSec,
                'header' => "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);

        $stream = @fopen($url, 'rb', false, $ctx);
        if (!is_resource($stream)) {
            return ['status' => 0, 'body' => ''];
        }

        try {
            $meta = stream_get_meta_data($stream);
            $status = 0;
            if (isset($meta['wrapper_data']) && is_array($meta['wrapper_data'])) {
                foreach ($meta['wrapper_data'] as $line) {
                    if (is_string($line) && preg_match('#^HTTP/1\.[01]\s+(\d{3})#', $line, $m)) {
                        $status = (int) $m[1];
                        break;
                    }
                }
            }

            $limit = $maxBytes + 1;
            $body = '';
            while (!feof($stream) && strlen($body) < $limit) {
                $remainingTime = $deadline - microtime(true);
                if ($remainingTime <= 0.0) {
                    return ['status' => 0, 'body' => ''];
                }
                $sec = (int) floor($remainingTime);
                $usec = (int) (($remainingTime - $sec) * 1_000_000);
                stream_set_timeout($stream, $sec, $usec);

                $chunk = @fread($stream, min(4096, $limit - strlen($body)));
                if ($chunk === false) {
                    return ['status' => 0, 'body' => ''];
                }
                $streamMeta = stream_get_meta_data($stream);
                if (!empty($streamMeta['timed_out'])) {
                    return ['status' => 0, 'body' => ''];
                }
                if ($chunk === '') {
                    break;
                }
                $body .= $chunk;
            }

            return ['status' => $status, 'body' => $body];
        } finally {
            @fclose($stream);
        }
    }
}
