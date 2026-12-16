<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

use XDevPlatform\ChatXdk\Internal\Native;

final class ChatXdkUtilities
{
    public static function encryptedFileSize(int $plaintextSize): int
    {
        if ($plaintextSize < 0) {
            throw new InvalidInputException('plaintextSize must be a non-negative integer');
        }
        $raw = Native::consume(Native::ffi()->chat_xdk_encrypted_file_size($plaintextSize));
        return (int) $raw;
    }

    public static function bytesToBase64(string $data): string
    {
        return Native::withBytes(
            $data,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_bytes_to_base64($ptr, $len)
            ),
        );
    }

    public static function base64ToBytes(string $b64): string
    {
        $inner = Native::consume(Native::ffi()->chat_xdk_base64_to_bytes(Native::cstr($b64)));
        return Native::b64Decode($inner);
    }

    public static function bytesToHex(string $data): string
    {
        return Native::withBytes(
            $data,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_bytes_to_hex($ptr, $len)
            ),
        );
    }

    public static function hexToBytes(string $hex): string
    {
        $inner = Native::consume(Native::ffi()->chat_xdk_hex_to_bytes(Native::cstr($hex)));
        return Native::b64Decode($inner);
    }

    public static function detectMimeType(string $data): ?string
    {
        $result = Native::withBytes(
            $data,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_detect_mime_type($ptr, $len)
            ),
        );
        return $result === '' ? null : $result;
    }

    public static function detectImageDimensions(string $data): ?ImageDimensions
    {
        $json = Native::withBytes(
            $data,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_detect_image_dimensions($ptr, $len)
            ),
        );
        if ($json === '' || $json === 'null') {
            return null;
        }
        $decoded = Native::jsonDecode($json);
        return is_array($decoded) ? ImageDimensions::fromArray($decoded) : null;
    }

    /**
     * Extract rich-text entities (emails, URLs, hashtags, mentions, cashtags)
     * from $text. Returned descriptors are sorted by start, non-overlapping,
     * and carry half-open UTF-16 code-unit offsets.
     *
     * @return list<EntityDescriptor>
     */
    public static function extractEntities(string $text): array
    {
        $json = Native::consume(Native::ffi()->chat_xdk_extract_entities(Native::cstr($text)));
        $decoded = Native::jsonDecode($json);
        if (!is_array($decoded)) {
            return [];
        }
        $out = [];
        foreach ($decoded as $item) {
            if (is_array($item) && count($item) === 3) {
                $out[] = new EntityDescriptor((int) $item[0], (int) $item[1], (string) $item[2]);
            }
        }
        return $out;
    }

    /**
     * Convert a UTF-8 byte offset in $text (e.g., from strpos()/strlen()) to a
     * UTF-16 code-unit offset for EntityDescriptor.
     */
    public static function utf8ByteOffsetToUtf16(string $text, int $byteOffset): int
    {
        if (preg_match('//u', $text) !== 1) {
            throw new InvalidInputException('text is not valid UTF-8');
        }
        $byteLen = strlen($text);
        if ($byteOffset < 0 || $byteOffset > $byteLen) {
            throw new InvalidInputException(
                "byte_offset {$byteOffset} is out of range for text of {$byteLen} bytes"
            );
        }
        if ($byteOffset < $byteLen && (ord($text[$byteOffset]) & 0xC0) === 0x80) {
            throw new InvalidInputException(
                "byte_offset {$byteOffset} does not lie on a UTF-8 character boundary"
            );
        }

        $utf16 = 0;
        $i = 0;
        while ($i < $byteOffset) {
            $b = ord($text[$i]);
            if ($b < 0x80) {
                $i += 1;
                $utf16 += 1;
            } elseif (($b & 0xE0) === 0xC0) {
                $i += 2;
                $utf16 += 1;
            } elseif (($b & 0xF0) === 0xE0) {
                $i += 3;
                $utf16 += 1;
            } else {
                $i += 4;
                $utf16 += 2;
            }
        }
        return $utf16;
    }

    /**
     * Convert a Unicode code-point offset in $text (e.g., from mb_strpos()) to
     * a UTF-16 code-unit offset for EntityDescriptor.
     */
    public static function codePointOffsetToUtf16(string $text, int $codePointOffset): int
    {
        if (preg_match('//u', $text) !== 1) {
            throw new InvalidInputException('text is not valid UTF-8');
        }
        if ($codePointOffset < 0) {
            throw new InvalidInputException("code_point_offset {$codePointOffset} is out of range");
        }

        $byteLen = strlen($text);
        $utf16 = 0;
        $cp = 0;
        $i = 0;
        while ($cp < $codePointOffset) {
            if ($i >= $byteLen) {
                throw new InvalidInputException(
                    "code_point_offset {$codePointOffset} is out of range for text of {$cp} code points"
                );
            }
            $b = ord($text[$i]);
            if ($b < 0x80) {
                $i += 1;
                $utf16 += 1;
            } elseif (($b & 0xE0) === 0xC0) {
                $i += 2;
                $utf16 += 1;
            } elseif (($b & 0xF0) === 0xE0) {
                $i += 3;
                $utf16 += 1;
            } else {
                $i += 4;
                $utf16 += 2;
            }
            $cp += 1;
        }
        return $utf16;
    }
}
