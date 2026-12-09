<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

use XDevPlatform\ChatXdk\Internal\Native;

/**
 * Returned by prepareConversationKeyChange, prepareGroupCreate,
 * prepareGroupMembersChange, and prepareGroupMembersRemove.
 *
 * `$conversationKey` holds raw secret key bytes: it is omitted from
 * toArray()/jsonSerialize() and redacted in __debugInfo().
 */
final class PreparedConversationChange implements \JsonSerializable
{
    /**
     * @param list<ConversationParticipantKey> $conversationParticipantKeys
     * @param list<ActionSignature> $actionSignatures
     * @param list<ConversationParticipantKey> $connectedAppConversationKeys
     * @param array<string, mixed> $requestBody
     * @param list<SkippedConnectedApp> $skippedConnectedApps
     */
    public function __construct(
        public readonly string $conversationId,
        public readonly ?string $conversationKey,
        public readonly string $conversationKeyVersion,
        public readonly array $conversationParticipantKeys,
        public readonly array $actionSignatures,
        public readonly array $connectedAppConversationKeys = [],
        public readonly ?string $encryptedTitle = null,
        public readonly ?string $encryptedDescription = null,
        public readonly string $restConversationId = '',
        public readonly array $requestBody = [],
        public readonly array $skippedConnectedApps = [],
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $rawKey = isset($data['conversation_key']) && is_string($data['conversation_key'])
            ? Native::b64Decode($data['conversation_key'])
            : null;

        $pks = [];
        if (isset($data['conversation_participant_keys']) && is_array($data['conversation_participant_keys'])) {
            foreach ($data['conversation_participant_keys'] as $entry) {
                if (is_array($entry)) {
                    $pks[] = ConversationParticipantKey::fromArray($entry);
                }
            }
        }

        $appKeys = [];
        if (isset($data['connected_app_conversation_keys']) && is_array($data['connected_app_conversation_keys'])) {
            foreach ($data['connected_app_conversation_keys'] as $entry) {
                if (is_array($entry)) {
                    $appKeys[] = ConversationParticipantKey::fromArray($entry);
                }
            }
        }

        $sigs = [];
        if (isset($data['action_signatures']) && is_array($data['action_signatures'])) {
            foreach ($data['action_signatures'] as $entry) {
                if (is_array($entry)) {
                    $sigs[] = ActionSignature::fromArray($entry);
                }
            }
        }

        $skipped = [];
        if (isset($data['skipped_connected_apps']) && is_array($data['skipped_connected_apps'])) {
            foreach ($data['skipped_connected_apps'] as $entry) {
                if (is_array($entry)) {
                    $skipped[] = SkippedConnectedApp::fromArray($entry);
                }
            }
        }

        $reqBody = isset($data['request_body']) && is_array($data['request_body'])
            ? $data['request_body']
            : [];

        return new self(
            conversationId: (string) ($data['conversation_id'] ?? ''),
            conversationKey: $rawKey,
            conversationKeyVersion: (string) ($data['conversation_key_version'] ?? ''),
            conversationParticipantKeys: $pks,
            actionSignatures: $sigs,
            connectedAppConversationKeys: $appKeys,
            encryptedTitle: isset($data['encrypted_title']) ? (string) $data['encrypted_title'] : null,
            encryptedDescription: isset($data['encrypted_description']) ? (string) $data['encrypted_description'] : null,
            restConversationId: (string) ($data['rest_conversation_id'] ?? ''),
            requestBody: $reqBody,
            skippedConnectedApps: $skipped,
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'conversation_id' => $this->conversationId,
            'conversation_key_version' => $this->conversationKeyVersion,
            'conversation_participant_keys' => array_map(
                static fn (ConversationParticipantKey $k): array => $k->toArray(),
                $this->conversationParticipantKeys,
            ),
            'action_signatures' => array_map(
                static fn (ActionSignature $s): array => $s->toArray(),
                $this->actionSignatures,
            ),
            'rest_conversation_id' => $this->restConversationId,
            'request_body' => $this->requestBody,
        ];
        if ($this->connectedAppConversationKeys !== []) {
            $out['connected_app_conversation_keys'] = array_map(
                static fn (ConversationParticipantKey $k): array => $k->toArray(),
                $this->connectedAppConversationKeys,
            );
        }
        if ($this->encryptedTitle !== null) {
            $out['encrypted_title'] = $this->encryptedTitle;
        }
        if ($this->encryptedDescription !== null) {
            $out['encrypted_description'] = $this->encryptedDescription;
        }
        if ($this->skippedConnectedApps !== []) {
            $out['skipped_connected_apps'] = array_map(
                static fn (SkippedConnectedApp $s): array => $s->toArray(),
                $this->skippedConnectedApps,
            );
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

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'conversationId' => $this->conversationId,
            'conversationKey' => $this->conversationKey !== null ? '[REDACTED]' : null,
            'conversationKeyVersion' => $this->conversationKeyVersion,
            'conversationParticipantKeysCount' => count($this->conversationParticipantKeys),
            'connectedAppConversationKeysCount' => count($this->connectedAppConversationKeys),
            'actionSignaturesCount' => count($this->actionSignatures),
            'restConversationId' => $this->restConversationId,
        ];
    }
}
