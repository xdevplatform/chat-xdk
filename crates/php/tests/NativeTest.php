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

        [$copied, $hex] = TestHelper::withDeprecationsAsExceptions(static fn (): array => [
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
}
