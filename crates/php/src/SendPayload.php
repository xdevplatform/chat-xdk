<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class SendPayload implements \JsonSerializable
{
    /**
     * @param array<string, mixed> $requestBody
     */
    public function __construct(
        public readonly string $messageId,
        public readonly string $eventB64,
        public readonly string $encodedMessageCreateEvent,
        public readonly string $signature,
        public readonly string $encodedMessageEventSignature,
        public readonly SignatureInfo $signatureInfo,
        public readonly string $conversationKeyVersion,
        public readonly bool $shouldNotify,
        public readonly string $xdkVersion,
        public readonly string $restConversationId = '',
        public readonly array $requestBody = [],
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $sigInfo = isset($data['signature_info']) && is_array($data['signature_info'])
            ? $data['signature_info']
            : [];
        $reqBody = isset($data['request_body']) && is_array($data['request_body'])
            ? $data['request_body']
            : [];

        return new self(
            messageId: (string) ($data['message_id'] ?? ''),
            eventB64: (string) ($data['event_b64'] ?? ''),
            encodedMessageCreateEvent: (string) ($data['encoded_message_create_event'] ?? ''),
            signature: (string) ($data['signature'] ?? ''),
            encodedMessageEventSignature: (string) ($data['encoded_message_event_signature'] ?? ''),
            signatureInfo: SignatureInfo::fromArray($sigInfo),
            conversationKeyVersion: (string) ($data['conversation_key_version'] ?? ''),
            shouldNotify: ($data['should_notify'] ?? false) === true,
            xdkVersion: (string) ($data['xdk_version'] ?? ''),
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
            'message_id' => $this->messageId,
            'event_b64' => $this->eventB64,
            'encoded_message_create_event' => $this->encodedMessageCreateEvent,
            'signature' => $this->signature,
            'encoded_message_event_signature' => $this->encodedMessageEventSignature,
            'signature_info' => $this->signatureInfo->toArray(),
            'conversation_key_version' => $this->conversationKeyVersion,
            'should_notify' => $this->shouldNotify,
            'xdk_version' => $this->xdkVersion,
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
