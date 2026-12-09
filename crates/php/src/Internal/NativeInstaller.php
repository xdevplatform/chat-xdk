<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Internal;

use XDevPlatform\ChatXdk\Version;

/**
 * Downloads and SHA-256 verifies prebuilt chat_xdk_ffi shared libraries from
 * GitHub Releases (or a configured mirror via CHAT_XDK_RELEASE_BASE_URL).
 *
 * @internal
 */
final class NativeInstaller
{
    public const DEFAULT_RELEASE_REPO = 'xdevplatform/chat-xdk';

    public static function checksumManifestPath(): string
    {
        return NativeLoader::packageRoot() . \DIRECTORY_SEPARATOR . 'native-checksums.json';
    }

    /**
     * Composer script hook (`post-install-cmd` / `post-update-cmd`).
     */
    public static function composerPostInstall(): void
    {
        if (getenv('CHAT_XDK_SKIP_NATIVE_INSTALL') === '1') {
            return;
        }
        $libPathEnv = getenv('CHAT_XDK_LIB_PATH');
        if (is_string($libPathEnv) && $libPathEnv !== '') {
            return;
        }
        if (!is_file(self::checksumManifestPath())) {
            return;
        }

        self::install();
    }

    /**
     * Download and verify prebuilt native library files into `native/<rid>/<lib>`.
     *
     * @return array<string, string> Map of installed RID => absolute file path
     */
    public static function install(
        ?string $rid = null,
        bool $all = false,
        bool $force = false,
        ?string $baseUrl = null,
        ?string $targetDir = null,
        ?string $manifestPath = null,
    ): array {
        $manifestFile = $manifestPath ?? self::checksumManifestPath();
        if (!is_file($manifestFile)) {
            throw new \RuntimeException(
                "Native checksum manifest not found at {$manifestFile}. "
                . 'In a source checkout, build the library with `cargo build -p chat-xdk-ffi --release` '
                . 'and set CHAT_XDK_LIB_PATH=target/release.'
            );
        }

        $raw = file_get_contents($manifestFile);
        if ($raw === false) {
            throw new \RuntimeException("Unable to read {$manifestFile}");
        }

        /** @var mixed $manifest */
        $manifest = json_decode($raw, true, 512, \JSON_THROW_ON_ERROR);
        if (!is_array($manifest) || !isset($manifest['assets']) || !is_array($manifest['assets'])) {
            throw new \RuntimeException("Invalid native checksum manifest: {$manifestFile}");
        }

        $version = isset($manifest['version']) && is_string($manifest['version'])
            ? $manifest['version']
            : Version::VERSION;

        $assets = $manifest['assets'];
        if ($all) {
            $rids = array_keys($assets);
        } else {
            $detected = $rid ?? NativeLoader::detectRid();
            if ($detected === null) {
                throw new \RuntimeException(
                    'Unsupported platform (' . \PHP_OS_FAMILY . ' / ' . php_uname('m') . '). '
                    . 'Build chat-xdk-ffi from source and set CHAT_XDK_LIB_PATH.'
                );
            }
            $rids = [$detected];
        }

        $resolvedBaseUrl = $baseUrl;
        if ($resolvedBaseUrl === null || $resolvedBaseUrl === '') {
            $envBase = getenv('CHAT_XDK_RELEASE_BASE_URL');
            if (is_string($envBase) && $envBase !== '') {
                $resolvedBaseUrl = $envBase;
            } else {
                $resolvedBaseUrl = sprintf(
                    'https://github.com/%s/releases/download/v%s',
                    self::DEFAULT_RELEASE_REPO,
                    $version,
                );
            }
        }
        $resolvedBaseUrl = rtrim($resolvedBaseUrl, '/');

        $destRoot = $targetDir ?? (NativeLoader::packageRoot() . \DIRECTORY_SEPARATOR . 'native');
        $installed = [];

        foreach ($rids as $targetRid) {
            if (!isset($assets[$targetRid]) || !is_array($assets[$targetRid])) {
                throw new \RuntimeException("No prebuilt native asset registered for platform '{$targetRid}'");
            }
            $entry = $assets[$targetRid];
            $fileName = (string) ($entry['file'] ?? NativeLoader::libraryFileName($targetRid));
            $assetName = (string) ($entry['asset'] ?? '');
            $expectedSha256 = strtolower((string) ($entry['sha256'] ?? ''));
            $expectedGzSha256 = strtolower((string) ($entry['gz_sha256'] ?? ''));

            if ($assetName === '' || !preg_match('/^[0-9a-f]{64}$/', $expectedSha256)) {
                throw new \RuntimeException("Invalid manifest entry for '{$targetRid}'");
            }

            $destDir = rtrim($destRoot, '/\\') . \DIRECTORY_SEPARATOR . $targetRid;
            $destPath = $destDir . \DIRECTORY_SEPARATOR . $fileName;

            if (!$force && is_file($destPath)) {
                $existingHash = hash_file('sha256', $destPath);
                if (is_string($existingHash) && hash_equals($expectedSha256, strtolower($existingHash))) {
                    $installed[$targetRid] = $destPath;
                    continue;
                }
            }

            $url = $resolvedBaseUrl . '/' . rawurlencode($assetName);
            $payload = self::download($url);

            if ($expectedGzSha256 !== '' && preg_match('/^[0-9a-f]{64}$/', $expectedGzSha256)) {
                $actualGzHash = hash('sha256', $payload);
                if (!hash_equals($expectedGzSha256, $actualGzHash)) {
                    throw new \RuntimeException(
                        "Checksum mismatch for downloaded archive {$assetName}: "
                        . "expected {$expectedGzSha256}, got {$actualGzHash}"
                    );
                }
            }

            $binary = str_ends_with($assetName, '.gz') ? self::gunzip($payload, $assetName) : $payload;
            $actualHash = hash('sha256', $binary);
            if (!hash_equals($expectedSha256, $actualHash)) {
                throw new \RuntimeException(
                    "Checksum mismatch for {$fileName} ({$targetRid}): "
                    . "expected {$expectedSha256}, got {$actualHash}"
                );
            }

            if (!is_dir($destDir) && !@mkdir($destDir, 0755, true) && !is_dir($destDir)) {
                throw new \RuntimeException("Failed to create directory {$destDir}");
            }

            $tmp = $destPath . '.' . getmypid() . '.tmp';
            if (file_put_contents($tmp, $binary) === false) {
                @unlink($tmp);
                throw new \RuntimeException("Failed to write {$tmp}");
            }
            @chmod($tmp, 0755);
            if (!rename($tmp, $destPath)) {
                @unlink($tmp);
                throw new \RuntimeException("Failed to move {$tmp} into {$destPath}");
            }

            $installed[$targetRid] = $destPath;
        }

        return $installed;
    }

    private static function gunzip(string $compressed, string $assetName): string
    {
        if (!function_exists('gzdecode')) {
            throw new \RuntimeException("PHP ext-zlib is required to decompress {$assetName}");
        }
        $decoded = @gzdecode($compressed);
        if (!is_string($decoded)) {
            throw new \RuntimeException("Failed to decompress {$assetName}");
        }
        return $decoded;
    }

    private static function download(string $url): string
    {
        if (str_starts_with($url, 'file://')) {
            $localPath = rawurldecode(substr($url, 7));
            $data = @file_get_contents($localPath);
            if ($data === false) {
                throw new \RuntimeException("Failed to read local asset {$localPath}");
            }
            return $data;
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            if ($ch === false) {
                throw new \RuntimeException("Failed to initialize cURL for {$url}");
            }
            curl_setopt_array($ch, [
                \CURLOPT_RETURNTRANSFER => true,
                \CURLOPT_FOLLOWLOCATION => true,
                \CURLOPT_MAXREDIRS => 5,
                \CURLOPT_CONNECTTIMEOUT => 15,
                \CURLOPT_TIMEOUT => 120,
                \CURLOPT_PROTOCOLS => \CURLPROTO_HTTP | \CURLPROTO_HTTPS,
                \CURLOPT_REDIR_PROTOCOLS => \CURLPROTO_HTTP | \CURLPROTO_HTTPS,
                \CURLOPT_USERAGENT => 'chat-xdk-php/' . Version::VERSION,
            ]);
            $body = curl_exec($ch);
            $status = (int) curl_getinfo($ch, \CURLINFO_RESPONSE_CODE);
            $err = curl_error($ch);
            curl_close($ch);

            if (!is_string($body) || $status < 200 || $status >= 300) {
                throw new \RuntimeException(
                    "Failed to download {$url} (HTTP {$status}" . ($err !== '' ? ": {$err}" : '') . ')'
                );
            }
            return $body;
        }

        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'timeout' => 120,
                'follow_location' => 1,
                'max_redirects' => 5,
                'header' => 'User-Agent: chat-xdk-php/' . Version::VERSION . "\r\n",
            ],
        ]);
        $data = @file_get_contents($url, false, $ctx);
        if ($data === false) {
            throw new \RuntimeException("Failed to download {$url}");
        }
        return $data;
    }
}
