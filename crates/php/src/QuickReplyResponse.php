<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class QuickReplyResponse implements \JsonSerializable
{
    public function __construct(
        public ?QuickReplyOptionsResponse $options = null,
    ) {}

    /**
     * @param self|array<string, mixed> $data
     */
    public static function fromArray(self|array $data): self
    {
        if ($data instanceof self) {
            return $data;
        }
        $opts = isset($data['options']) && (is_array($data['options']) || $data['options'] instanceof QuickReplyOptionsResponse)
            ? QuickReplyOptionsResponse::fromArray($data['options'])
            : null;
        return new self(options: $opts);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->options !== null) {
            $out['options'] = (object) $this->options->toArray();
        }
        return $out;
    }

    public function jsonSerialize(): object
    {
        return (object) $this->toArray();
    }
}
