<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class GroupText implements \JsonSerializable
{
    public function __construct(
        public readonly string $kind,
        public readonly ?string $text = null,
        public readonly ?string $raw = null,
    ) {}

    /**
     * @param self|array<string, mixed>|null $data
     */
    public static function fromArray(self|array|null $data): ?self
    {
        if ($data === null) {
            return null;
        }
        if ($data instanceof self) {
            return $data;
        }
        return new self(
            kind: (string) ($data['kind'] ?? ''),
            text: array_key_exists('text', $data) && $data['text'] !== null ? (string) $data['text'] : null,
            raw: array_key_exists('raw', $data) && $data['raw'] !== null ? (string) $data['raw'] : null,
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $out = ['kind' => $this->kind];
        if ($this->text !== null) {
            $out['text'] = $this->text;
        }
        if ($this->raw !== null) {
            $out['raw'] = $this->raw;
        }
        return $out;
    }

    /**
     * @return array<string, string>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
