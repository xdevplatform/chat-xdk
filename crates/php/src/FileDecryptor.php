<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

use XDevPlatform\ChatXdk\Internal\Native;

/**
 * Incremental decryptor for one encrypted file.
 *
 * Feed encrypted bytes in chunks with push(), then call finish() once at EOF.
 * finish() throws if the file was truncated. Call close() when done (or let
 * __destruct() release it).
 */
final class FileDecryptor
{
    private ?\FFI\CData $handle;

    /**
     * @internal
     */
    public static function create(\FFI\CData $chatHandle, string $paramsJson): self
    {
        $ffi = Native::ffi();
        $out = $ffi->new('FileDecryptorHandle*');
        Native::consume($ffi->chat_xdk_file_decryptor_new($chatHandle, Native::cstr($paramsJson), \FFI::addr($out)));
        return new self($out);
    }

    private function __construct(\FFI\CData $handle)
    {
        $this->handle = $handle;
    }

    public function __destruct()
    {
        $this->close();
    }

    public function push(string $ciphertext): string
    {
        $h = $this->requireHandle();
        $b64 = Native::b64Encode($ciphertext);
        $resultB64 = Native::consume(Native::ffi()->chat_xdk_file_decryptor_push($h, Native::cstr($b64)));
        return Native::b64Decode($resultB64);
    }

    public function finish(): string
    {
        $h = $this->requireHandle();
        $resultB64 = Native::consume(Native::ffi()->chat_xdk_file_decryptor_finish($h));
        return Native::b64Decode($resultB64);
    }

    public function isClosed(): bool
    {
        return $this->handle === null;
    }

    public function close(): void
    {
        if ($this->handle === null) {
            return;
        }
        $h = $this->handle;
        $this->handle = null;
        if (!\FFI::isNull($h)) {
            Native::ffi()->chat_xdk_file_decryptor_free($h);
        }
    }

    private function requireHandle(): \FFI\CData
    {
        if ($this->handle === null || \FFI::isNull($this->handle)) {
            throw new InvalidStateException('FileDecryptor is closed');
        }
        return $this->handle;
    }
}
