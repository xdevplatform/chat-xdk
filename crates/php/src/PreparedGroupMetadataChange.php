<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class PreparedGroupMetadataChange implements \JsonSerializable
{
    /**
     * @param list<ActionSignature> $actionSignatures
     * @param array<string, mixed> $requestBody
     */
    public function __construct(
        public readonly string $encryptedValue,
        public readonly string $conversationKeyVersion,
        public readonly array $actionSignatures,
        public readonly string $restConversationId = '',
        public readonly array $requestBody = [],
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $sigs = [];
        if (isset($data['action_signatures']) && is_array($data['action_signatures'])) {
            foreach ($data['action_signatures'] as $entry) {
                if (is_array($entry)) {
                    $sigs[] = ActionSignature::fromArray($entry);
                }
            }
        }
        $reqBody = isset($data['request_body']) && is_array($data['request_body'])
            ? $data['request_body']
            : [];

        return new self(
            encryptedValue: (string) ($data['encrypted_value'] ?? ''),
            conversationKeyVersion: (string) ($data['conversation_key_version'] ?? ''),
            actionSignatures: $sigs,
            restConversationId: (string) ($data['rest_conversation_id'] ?? ''),
            requestBody: $reqBody,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'encrypted_value' => $this->encryptedValue,
            'conversation_key_version' => $this->conversationKeyVersion,
            'action_signatures' => array_map(static fn (ActionSignature $s): array => $s->toArray(), $this->actionSignatures),
            'rest_conversation_id' => $this->restConversationId,
            'request_body' => $this->requestBody,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
