<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\Internal\NativeInstaller;
use XDevPlatform\ChatXdk\Version;

final class NativeInstallerTest extends TestCase
{
    public function testDownloadsDecompressesVerifiesChecksumAndSkipsWhenValid(): void
    {
        $tmpRoot = sys_get_temp_dir() . '/chat_xdk_installer_test_' . getmypid() . '_' . bin2hex(random_bytes(4));
        $assetsDir = $tmpRoot . '/release';
        $destDir = $tmpRoot . '/native';
        mkdir($assetsDir, 0755, true);

        try {
            $fakeBinary = "ELF\x00chat-xdk-fake-lib-" . str_repeat('A', 2048);
            $gzPayload = gzencode($fakeBinary, 9);
            $this->assertTrue(is_string($gzPayload));
            $assetName = 'chat-xdk-ffi-v0.8.1-linux-x64.so.gz';
            file_put_contents($assetsDir . '/' . $assetName, $gzPayload);

            $manifestPath = $tmpRoot . '/native-checksums.json';
            $manifest = [
                'version' => '0.8.1',
                'assets' => [
                    'linux-x64' => [
                        'file' => 'libchat_xdk_ffi.so',
                        'asset' => $assetName,
                        'sha256' => hash('sha256', $fakeBinary),
                        'gz_sha256' => hash('sha256', $gzPayload),
                    ],
                ],
            ];
            file_put_contents($manifestPath, json_encode($manifest, \JSON_THROW_ON_ERROR));

            $installed = NativeInstaller::install(
                rid: 'linux-x64',
                baseUrl: 'file://' . $assetsDir,
                targetDir: $destDir,
                manifestPath: $manifestPath,
            );

            $expectedPath = $destDir . '/linux-x64/libchat_xdk_ffi.so';
            $this->assertSame(['linux-x64' => $expectedPath], $installed);
            $this->assertSame($fakeBinary, file_get_contents($expectedPath));

            // Second install with unreachable base URL succeeds without re-downloading because checksum matches.
            $again = NativeInstaller::install(
                rid: 'linux-x64',
                baseUrl: 'file://' . $tmpRoot . '/does-not-exist',
                targetDir: $destDir,
                manifestPath: $manifestPath,
            );
            $this->assertSame(['linux-x64' => $expectedPath], $again);

            // Tampered archive is rejected before writing.
            file_put_contents($assetsDir . '/' . $assetName, gzencode('tampered-binary'));
            $err = TestHelper::expectThrows(\RuntimeException::class, static function () use ($assetsDir, $destDir, $manifestPath): void {
                NativeInstaller::install(
                    rid: 'linux-x64',
                    force: true,
                    baseUrl: 'file://' . $assetsDir,
                    targetDir: $destDir,
                    manifestPath: $manifestPath,
                );
            });
            $this->assertStringContainsString('Checksum mismatch', $err->getMessage());
            // Existing verified binary remains intact.
            $this->assertSame($fakeBinary, file_get_contents($expectedPath));
        } finally {
            self::rmTree($tmpRoot);
        }
    }

    public function testFetchesRemoteManifestAndCachesForOfflineReuse(): void
    {
        $tmpRoot = sys_get_temp_dir() . '/chat_xdk_installer_remote_' . getmypid() . '_' . bin2hex(random_bytes(4));
        $assetsDir = $tmpRoot . '/release';
        $destDir = $tmpRoot . '/native';
        mkdir($assetsDir, 0755, true);

        try {
            $fakeBinary = "ELF\x00chat-xdk-remote-lib-" . str_repeat('B', 2048);
            $gzPayload = gzencode($fakeBinary, 9);
            $this->assertTrue(is_string($gzPayload));
            $version = Version::VERSION;
            $assetName = "chat-xdk-ffi-v{$version}-linux-x64.so.gz";
            file_put_contents($assetsDir . '/' . $assetName, $gzPayload);

            $manifest = [
                'version' => $version,
                'assets' => [
                    'linux-x64' => [
                        'file' => 'libchat_xdk_ffi.so',
                        'asset' => $assetName,
                        'sha256' => hash('sha256', $fakeBinary),
                        'gz_sha256' => hash('sha256', $gzPayload),
                    ],
                ],
            ];
            file_put_contents(
                $assetsDir . '/native-checksums.json',
                json_encode($manifest, \JSON_THROW_ON_ERROR),
            );

            $installed = NativeInstaller::install(
                rid: 'linux-x64',
                baseUrl: 'file://' . $assetsDir,
                targetDir: $destDir,
            );

            $expectedPath = $destDir . '/linux-x64/libchat_xdk_ffi.so';
            $this->assertSame(['linux-x64' => $expectedPath], $installed);
            $this->assertSame($fakeBinary, file_get_contents($expectedPath));
            $this->assertTrue(is_file($destDir . '/native-checksums.json'));

            // Second install with unreachable base URL reuses the cached manifest and verified binary.
            $again = NativeInstaller::install(
                rid: 'linux-x64',
                baseUrl: 'file://' . $tmpRoot . '/does-not-exist',
                targetDir: $destDir,
            );
            $this->assertSame(['linux-x64' => $expectedPath], $again);

            // Force bypasses the cached manifest and re-fetches from the base URL.
            $err = TestHelper::expectThrows(\RuntimeException::class, static function () use ($tmpRoot, $destDir): void {
                NativeInstaller::install(
                    rid: 'linux-x64',
                    force: true,
                    baseUrl: 'file://' . $tmpRoot . '/does-not-exist',
                    targetDir: $destDir,
                );
            });
            $this->assertStringContainsString('Failed to fetch native checksum manifest', $err->getMessage());
        } finally {
            self::rmTree($tmpRoot);
        }
    }

    public function testHttpDownloadRaisesNoDeprecation(): void
    {
        $tmpRoot = sys_get_temp_dir() . '/chat_xdk_installer_http_' . getmypid() . '_' . bin2hex(random_bytes(4));
        $destDir = $tmpRoot . '/native';
        mkdir($tmpRoot, 0755, true);

        $fakeBinary = 'chat-xdk-http-lib-' . str_repeat('C', 2048);
        // The stub answers every path with the same body, so it stands in for a release mirror.
        $server = new FeatureServer(200, $fakeBinary);
        try {
            $manifestPath = $tmpRoot . '/native-checksums.json';
            $manifest = [
                'version' => Version::VERSION,
                'assets' => [
                    'linux-x64' => [
                        'file' => 'libchat_xdk_ffi.so',
                        'asset' => 'chat-xdk-ffi-linux-x64.so',
                        'sha256' => hash('sha256', $fakeBinary),
                    ],
                ],
            ];
            file_put_contents($manifestPath, json_encode($manifest, \JSON_THROW_ON_ERROR));

            $installed = TestHelper::withDeprecationsAsExceptions(
                static fn (): array => NativeInstaller::install(
                    rid: 'linux-x64',
                    baseUrl: $server->endpoint,
                    targetDir: $destDir,
                    manifestPath: $manifestPath,
                ),
            );

            $expectedPath = $destDir . '/linux-x64/libchat_xdk_ffi.so';
            $this->assertSame(['linux-x64' => $expectedPath], $installed);
            $this->assertSame($fakeBinary, file_get_contents($expectedPath));
        } finally {
            $server->close();
            self::rmTree($tmpRoot);
        }
    }

    private static function rmTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            is_dir($path) ? self::rmTree($path) : @unlink($path);
        }
        @rmdir($dir);
    }
}
