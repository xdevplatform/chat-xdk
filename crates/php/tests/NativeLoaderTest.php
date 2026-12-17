<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\Internal\NativeLoader;

final class NativeLoaderTest extends TestCase
{
    public function testDetectRidAllSupportedPlatforms(): void
    {
        $this->assertSame('osx-arm64', NativeLoader::detectRid('Darwin', 'arm64'));
        $this->assertSame('osx-arm64', NativeLoader::detectRid('Darwin', 'aarch64'));
        $this->assertSame('osx-x64', NativeLoader::detectRid('Darwin', 'x86_64'));
        $this->assertSame('linux-x64', NativeLoader::detectRid('Linux', 'x86_64'));
        $this->assertSame('linux-arm64', NativeLoader::detectRid('Linux', 'aarch64'));
        $this->assertSame('win-x64', NativeLoader::detectRid('Windows', 'AMD64'));
        $this->assertSame('win-x64', NativeLoader::detectRid('Windows', 'x86_64'));
        $this->assertNull(NativeLoader::detectRid('FreeBSD', 'x86_64'));
        $this->assertNull(NativeLoader::detectRid('Linux', 'riscv64'));
    }

    public function testLibraryFileName(): void
    {
        $this->assertSame('libchat_xdk_ffi.dylib', NativeLoader::libraryFileName('osx-arm64'));
        $this->assertSame('libchat_xdk_ffi.dylib', NativeLoader::libraryFileName('osx-x64'));
        $this->assertSame('libchat_xdk_ffi.so', NativeLoader::libraryFileName('linux-x64'));
        $this->assertSame('libchat_xdk_ffi.so', NativeLoader::libraryFileName('linux-arm64'));
        $this->assertSame('chat_xdk_ffi.dll', NativeLoader::libraryFileName('win-x64'));

        TestHelper::expectThrows(\InvalidArgumentException::class, static function (): void {
            NativeLoader::libraryFileName('unsupported-rid');
        });
    }

    public function testPreloadLoadsLibrarySuccessfully(): void
    {
        $ffi = NativeLoader::preload();
        $this->assertSame(1, (int) $ffi->chat_xdk_abi_version());
    }
}
