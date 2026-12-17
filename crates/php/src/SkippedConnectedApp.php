<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class SkippedConnectedApp implements \JsonSerializable
{
    public function __construct(
        public readonly string $clientAppId,
        public readonly string $reason,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            clientAppId: (string) ($data['client_app_id'] ?? ''),
            reason: (string) ($data['reason'] ?? ''),
        );
    }

    /**
     * @return array<string, string>
     */
    public function toArray(): array
    {
        return [
            'client_app_id' => $this->clientAppId,
            'reason' => $this->reason,
        ];
    }

    /**
     * @return array<string, string>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
