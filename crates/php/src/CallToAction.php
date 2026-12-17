<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class CallToAction implements \JsonSerializable
{
    public function __construct(
        public ?string $label = null,
        public ?string $url = null,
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
            label: isset($data['label']) ? (string) $data['label'] : null,
            url: isset($data['url']) ? (string) $data['url'] : null,
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        $out = [];
        if ($this->label !== null) {
            $out['label'] = $this->label;
        }
        if ($this->url !== null) {
            $out['url'] = $this->url;
        }
        return $out;
    }

    public function jsonSerialize(): object
    {
        return (object) $this->toArray();
    }
}
