<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\Internal\FeatureHttp;

final class FeatureHttpTest extends TestCase
{
    public function testGetRaisesNoDeprecation(): void
    {
        $body = '{"features":{"v1_send":true}}';
        $server = new FeatureServer(200, $body);
        try {
            $answer = TestHelper::withDeprecationsAsExceptions(
                static fn (): array => FeatureHttp::get($server->endpoint, 2000, 65536),
            );
        } finally {
            $server->close();
        }

        $this->assertSame(['status' => 200, 'body' => $body], $answer);
    }

    public function testFailedGetRaisesNoDeprecation(): void
    {
        $answer = TestHelper::withDeprecationsAsExceptions(
            static fn (): array => FeatureHttp::get('http://127.0.0.1:1/unreachable', 2000, 65536),
        );

        $this->assertSame(['status' => 0, 'body' => ''], $answer);
    }
}
