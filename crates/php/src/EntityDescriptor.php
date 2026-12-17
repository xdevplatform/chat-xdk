<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

/**
 * Rich-text entity descriptor with half-open [start, end) UTF-16 code-unit
 * offsets (0 <= start < end <= utf16_len, without splitting a surrogate pair).
 *
 * Convert PHP UTF-8 byte offsets or mbstring character indices with
 * ChatXdkUtilities::utf8ByteOffsetToUtf16() and
 * ChatXdkUtilities::codePointOffsetToUtf16().
 */
final class EntityDescriptor implements \JsonSerializable
{
    public function __construct(
        public int $start,
        public int $end,
        public string $entityType,
    ) {}

    /**
     * @return array{0: int, 1: int, 2: string}
     */
    public function toTuple(): array
    {
        return [$this->start, $this->end, $this->entityType];
    }

    /**
     * @return array{0: int, 1: int, 2: string}
     */
    public function jsonSerialize(): array
    {
        return $this->toTuple();
    }
}
