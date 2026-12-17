<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class ImageDimensions implements \JsonSerializable
{
    public function __construct(
        public readonly int $width,
        public readonly int $height,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            width: (int) ($data['width'] ?? 0),
            height: (int) ($data['height'] ?? 0),
        );
    }

    /**
     * @return array{width: int, height: int}
     */
    public function toArray(): array
    {
        return [
            'width' => $this->width,
            'height' => $this->height,
        ];
    }

    /**
     * @return array{width: int, height: int}
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
