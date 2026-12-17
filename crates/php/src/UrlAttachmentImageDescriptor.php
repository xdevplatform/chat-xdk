<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class UrlAttachmentImageDescriptor implements \JsonSerializable
{
    public function __construct(
        public string $mediaHashKey,
        public int $filesizeBytes,
        public string $filename,
        public ?int $width = null,
        public ?int $height = null,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'media_hash_key' => $this->mediaHashKey,
            'filesize_bytes' => $this->filesizeBytes,
            'filename' => $this->filename,
        ];
        if ($this->width !== null) {
            $out['width'] = $this->width;
        }
        if ($this->height !== null) {
            $out['height'] = $this->height;
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
