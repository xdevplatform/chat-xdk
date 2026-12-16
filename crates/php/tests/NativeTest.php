<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\Internal\Native;

final class NativeTest extends TestCase
{
    public function testWithBytesRaisesNoDeprecation(): void
    {
        $bytes = "\x00\x01\xfe\xff";

        [$copied, $hex] = self::withDeprecationsAsExceptions(static fn (): array => [
            Native::withBytes(
                $bytes,
                static fn (?\FFI\CData $ptr, int $len): string => \FFI::string($ptr, $len),
                true,
            ),
            ChatXdkUtilities::bytesToHex($bytes),
        ]);

        $this->assertSame($bytes, $copied);
        $this->assertSame('0001feff', $hex);
    }

    /**
     * Run $fn the way an application that turns deprecations into exceptions runs the SDK.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    private static function withDeprecationsAsExceptions(callable $fn): mixed
    {
        set_error_handler(
            static function (int $severity, string $message, string $file, int $line): never {
                throw new \ErrorException($message, 0, $severity, $file, $line);
            },
            \E_DEPRECATED | \E_USER_DEPRECATED,
        );
        try {
            return $fn();
        } finally {
            restore_error_handler();
        }
    }
}
