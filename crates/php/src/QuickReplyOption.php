<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class QuickReplyOption implements \JsonSerializable
{
    public function __construct(
        public ?string $id = null,
        public ?string $label = null,
        public ?string $metadata = null,
        public ?string $description = null,
    ) {}

    /**
     * @param self|array<string, mixed> $data
     */
    public static function fromArray(self|array $data): self
    {
        if ($data instanceof self) {
            return $data;
        }
        return new self(
            id: isset($data['id']) ? (string) $data['id'] : null,
            label: isset($data['label']) ? (string) $data['label'] : null,
            metadata: isset($data['metadata']) ? (string) $data['metadata'] : null,
            description: isset($data['description']) ? (string) $data['description'] : null,
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->id !== null) {
            $out['id'] = $this->id;
        }
        if ($this->label !== null) {
            $out['label'] = $this->label;
        }
        if ($this->metadata !== null) {
            $out['metadata'] = $this->metadata;
        }
        if ($this->description !== null) {
            $out['description'] = $this->description;
        }
        return $out;
    }

    public function jsonSerialize(): object
    {
        return (object) $this->toArray();
    }
}
