<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class QuickReplyOptionsRequest implements \JsonSerializable
{
    /**
     * @param list<QuickReplyOption>|null $options
     */
    public function __construct(
        public ?string $id = null,
        public ?array $options = null,
    ) {}

    /**
     * @param self|array<string, mixed> $data
     */
    public static function fromArray(self|array $data): self
    {
        if ($data instanceof self) {
            return $data;
        }
        $opts = null;
        if (isset($data['options']) && is_array($data['options'])) {
            $opts = array_map(
                static fn (mixed $o): QuickReplyOption => QuickReplyOption::fromArray($o),
                $data['options'],
            );
        }
        return new self(
            id: isset($data['id']) ? (string) $data['id'] : null,
            options: $opts,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->id !== null) {
            $out['id'] = $this->id;
        }
        if ($this->options !== null) {
            $out['options'] = array_map(
                static fn (QuickReplyOption $o): object => (object) $o->toArray(),
                $this->options,
            );
        }
        return $out;
    }

    public function jsonSerialize(): object
    {
        return (object) $this->toArray();
    }
}
