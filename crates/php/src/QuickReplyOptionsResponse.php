<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class QuickReplyOptionsResponse implements \JsonSerializable
{
    public function __construct(
        public ?string $requestId = null,
        public ?string $metadata = null,
        public ?string $selectedOptionId = null,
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
            requestId: isset($data['request_id']) ? (string) $data['request_id'] : null,
            metadata: isset($data['metadata']) ? (string) $data['metadata'] : null,
            selectedOptionId: isset($data['selected_option_id']) ? (string) $data['selected_option_id'] : null,
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->requestId !== null) {
            $out['request_id'] = $this->requestId;
        }
        if ($this->metadata !== null) {
            $out['metadata'] = $this->metadata;
        }
        if ($this->selectedOptionId !== null) {
            $out['selected_option_id'] = $this->selectedOptionId;
        }
        return $out;
    }

    public function jsonSerialize(): object
    {
        return (object) $this->toArray();
    }
}
