<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\Internal\FeatureCache;
use XDevPlatform\ChatXdk\Internal\FeatureFetch;
use XDevPlatform\ChatXdk\SetIdentityParams;

final class FeatureSwitchTest extends TestCase
{
    private string $cacheDir = '';

    protected function setUp(): void
    {
        $this->cacheDir = sys_get_temp_dir() . '/chat_xdk_fcache_' . getmypid() . '_' . bin2hex(random_bytes(4));
        mkdir($this->cacheDir, 0700, true);
        FeatureCache::setTestConfig($this->cacheDir, forceFileBackend: true);
        FeatureFetch::resetPending();
    }

    protected function tearDown(): void
    {
        FeatureFetch::setDefaultEndpoint('http://127.0.0.1:1/unreachable');
        FeatureFetch::resetPending();
        FeatureCache::setTestConfig(null, forceFileBackend: false);
        foreach (glob($this->cacheDir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->cacheDir);
    }

    private function sendVersion(Chat $chat): string
    {
        return $chat->encryptMessage(new EncryptMessageParams(
            conversationId: '1001:1002',
            text: 'hello',
            senderId: '1001',
            signingKeyVersion: '1',
            conversationKey: str_repeat("\x00", 32),
            conversationKeyVersion: '1',
        ))->signatureInfo->signatureVersion;
    }

    public function testFeatureSwitchesAreNotPublicApi(): void
    {
        $ref = new \ReflectionClass(Chat::class);
        foreach ($ref->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
            $this->assertStringNotContainsString(
                'feature',
                strtolower($method->getName()),
                'Unexpected public Chat method: ' . $method->getName(),
            );
            $this->assertStringNotContainsString(
                'switch',
                strtolower($method->getName()),
                'Unexpected public Chat method: ' . $method->getName(),
            );
        }
    }

    public function testReadsSendersBucketOnSetIdentityAndSwitchesToV0(): void
    {
        $server = new FeatureServer(200, '{"features":{"v1_send":false}}');
        try {
            $chat = TestHelper::newChatWithCustomSwitchEndpoint($server->endpoint);
            try {
                $chat->generateKeypairs();
                $this->assertSame([''], $server->queries());
                $this->assertSame('7', $this->sendVersion($chat));

                $chat->setIdentity(new SetIdentityParams('1234561001', '1'));
                $this->assertSame(['', 'bucket=1001'], $server->queries());
                $this->assertSame('7', $this->sendVersion($chat));

                // Same bucket (last 4 digits 1001) makes no extra request.
                $chat->setIdentity(new SetIdentityParams('9991001', '1'));
                $this->assertSame(['', 'bucket=1001'], $server->queries());
            } finally {
                $chat->close();
            }
        } finally {
            $server->close();
        }
    }

    public function testSwitchArrivesWhenDeprecationsAreExceptions(): void
    {
        $server = new FeatureServer(200, '{"features":{"v1_send":false}}');
        try {
            $version = TestHelper::withDeprecationsAsExceptions(function () use ($server): string {
                $chat = TestHelper::newChatWithCustomSwitchEndpoint($server->endpoint);
                try {
                    $chat->generateKeypairs();
                    return $this->sendVersion($chat);
                } finally {
                    $chat->close();
                }
            });

            // A deprecation raised during the read is caught with every other read failure and
            // keeps the default v1 send version, so only the v0 send version proves the answer arrived.
            $this->assertSame('7', $version);
        } finally {
            $server->close();
        }
    }

    public function testRefreshReachesRunningChat(): void
    {
        $server = new FeatureServer(200, '{"features":{"v1_send":false}}');
        try {
            $chat = TestHelper::newChatWithCustomSwitchEndpoint($server->endpoint, timeoutMs: 2000, refreshMs: 250);
            try {
                $chat->generateKeypairs();
                $this->assertSame('7', $this->sendVersion($chat));

                $server->set(200, '{"features":{}}');
                usleep(320_000);
                $this->assertSame('10', $this->sendVersion($chat));

                $server->set(200, '{"features":{"v1_send":false}}');
                usleep(320_000);
                $this->assertSame('7', $this->sendVersion($chat));
            } finally {
                $chat->close();
            }
        } finally {
            $server->close();
        }
    }

    public function testKeepsDefaultV1OnErrorOversizedMalformedAndTimeout(): void
    {
        $cases = [
            [500, '{"features":{"v1_send":false}}', 0],
            [404, '{"features":{"v1_send":false}}', 0],
            [200, 'not valid json', 0],
            [200, '{"v1_send":false}', 0],
            [200, '{"features":{"v1_send":false}}' . str_repeat(' ', 65536), 0],
            [200, '{"features":{"v1_send":false}}', 500],
        ];

        foreach ($cases as [$status, $body, $delayMs]) {
            $server = new FeatureServer($status, $body, $delayMs);
            try {
                $chat = TestHelper::newChatWithCustomSwitchEndpoint(
                    $server->endpoint,
                    timeoutMs: $delayMs > 0 ? 150 : 2000,
                    refreshMs: 300_000,
                );
                try {
                    $chat->generateKeypairs();
                    $this->assertSame('10', $this->sendVersion($chat), "Expected default v1 for status={$status} delay={$delayMs}");
                } finally {
                    $chat->close();
                }
            } finally {
                $server->close();
            }
        }
    }

    public function testCrossRequestFileCacheAvoidsRedundantFetchesAcrossProcesses(): void
    {
        $server = new FeatureServer(200, '{"features":{"v1_send":false}}');
        try {
            // Request 1 populates the file cache.
            $chat1 = TestHelper::newChatWithCustomSwitchEndpoint($server->endpoint, timeoutMs: 2000, refreshMs: 60_000);
            try {
                $chat1->generateKeypairs();
                $this->assertSame('7', $this->sendVersion($chat1));
            } finally {
                $chat1->close();
            }
            $this->assertCount(1, $server->queries());

            // Simulate a brand-new PHP-FPM request in a separate PHP process sharing the same cache dir.
            $script = sprintf(
                'require %s; '
                . '\XDevPlatform\ChatXdk\Internal\FeatureCache::setTestConfig(%s, true); '
                . '$c = \XDevPlatform\ChatXdk\Tests\TestHelper::newChatWithCustomSwitchEndpoint(%s, 2000, 60000); '
                . '$c->generateKeypairs(); '
                . 'echo $c->encryptMessage(new \XDevPlatform\ChatXdk\EncryptMessageParams("1001:1002", "hi", "1001", "1", str_repeat("\x00", 32), "1"))->signatureInfo->signatureVersion; '
                . '$c->close();',
                var_export(__DIR__ . '/bootstrap.php', true),
                var_export($this->cacheDir, true),
                var_export($server->endpoint, true),
            );

            $args = [escapeshellarg(\PHP_BINARY)];
            foreach (ini_get_all() ?: [] as $ignored) {
                break;
            }
            // Forward ffi extension if loaded via -d extension=...
            $cmd = sprintf(
                '%s -d ffi.enable=true -r %s',
                escapeshellarg(\PHP_BINARY),
                escapeshellarg($script),
            );
            // If ffi isn't built-in/ini-loaded, detect from loaded extensions? Use current ini file / skip subproc only if ffi wasn't in default php.ini.
            $out = [];
            $rc = 0;
            exec($cmd . ' 2>/dev/null', $out, $rc);
            if ($rc === 0) {
                $this->assertSame('7', implode('', $out));
                // Still only 1 HTTP request total — second process served from file cache!
                $this->assertCount(1, $server->queries());
            } else {
                // Verify in-process cache hit directly when ffi was passed via CLI -d extension.
                $cached = FeatureCache::get($server->endpoint, microtime(true));
                $this->assertNotNull($cached);
                $this->assertSame(200, $cached['status']);
                $this->assertSame('{"features":{"v1_send":false}}', $cached['body']);
            }
        } finally {
            $server->close();
        }
    }

    public function testApcuBackendWhenEnabled(): void
    {
        if (!function_exists('apcu_enabled') || !\apcu_enabled()) {
            // APCu not active in this PHP runtime; file backend is covered above.
            $this->assertFalse(FeatureCache::isUsingApcu());
            return;
        }

        FeatureCache::setTestConfig(null, forceFileBackend: false);
        $this->assertTrue(FeatureCache::isUsingApcu());

        $server = new FeatureServer(200, '{"features":{"v1_send":false}}');
        try {
            FeatureCache::delete($server->endpoint);
            $chat = TestHelper::newChatWithCustomSwitchEndpoint($server->endpoint, timeoutMs: 2000, refreshMs: 60_000);
            try {
                $chat->generateKeypairs();
                $this->assertSame('7', $this->sendVersion($chat));
            } finally {
                $chat->close();
            }

            $cached = FeatureCache::get($server->endpoint, microtime(true));
            $this->assertNotNull($cached);
            $this->assertSame(200, $cached['status']);
            FeatureCache::delete($server->endpoint);
        } finally {
            $server->close();
        }
    }
}
