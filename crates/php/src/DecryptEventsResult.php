<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

final class DecryptEventsResult
{
    /**
     * @param list<DecryptedEvent> $events
     * @param array<string, string> $errors
     * @param array<string, UnverifiedKeyChange> $unverifiedKeyChanges
     * @param array<string, UndecryptableKeyChange> $undecryptableKeyChanges
     * @param array<string, RejectedSigningKey> $rejectedSigningKeys
     * @param array<string, MissingSigningKey> $missingSigningKeys
     */
    public function __construct(
        public readonly array $events,
        public readonly ConversationKeyResult $conversationKeys,
        public readonly array $errors,
        public readonly array $unverifiedKeyChanges,
        public readonly array $undecryptableKeyChanges,
        public readonly array $rejectedSigningKeys,
        public readonly array $missingSigningKeys,
    ) {}

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $events = [];
        if (isset($data['events']) && is_array($data['events'])) {
            foreach ($data['events'] as $row) {
                if (is_array($row)) {
                    $events[] = DecryptedEvent::fromArray($row);
                }
            }
        }

        $convKeys = ConversationKeyResult::fromArray(
            isset($data['conversation_keys']) && is_array($data['conversation_keys'])
                ? $data['conversation_keys']
                : null,
        );

        $errors = [];
        if (isset($data['errors']) && is_array($data['errors'])) {
            foreach ($data['errors'] as $k => $v) {
                $errors[(string) $k] = (string) $v;
            }
        }

        $unverified = [];
        if (isset($data['unverified_key_changes']) && is_array($data['unverified_key_changes'])) {
            foreach ($data['unverified_key_changes'] as $k => $v) {
                if (is_array($v)) {
                    $unverified[(string) $k] = UnverifiedKeyChange::fromArray($v);
                }
            }
        }

        $undecryptable = [];
        if (isset($data['undecryptable_key_changes']) && is_array($data['undecryptable_key_changes'])) {
            foreach ($data['undecryptable_key_changes'] as $k => $v) {
                if (is_array($v)) {
                    $undecryptable[(string) $k] = UndecryptableKeyChange::fromArray($v);
                }
            }
        }

        $rejected = [];
        if (isset($data['rejected_signing_keys']) && is_array($data['rejected_signing_keys'])) {
            foreach ($data['rejected_signing_keys'] as $k => $v) {
                if (is_array($v)) {
                    $rejected[(string) $k] = RejectedSigningKey::fromArray($v);
                }
            }
        }

        $missing = [];
        if (isset($data['missing_signing_keys']) && is_array($data['missing_signing_keys'])) {
            foreach ($data['missing_signing_keys'] as $k => $v) {
                if (is_array($v)) {
                    $missing[(string) $k] = MissingSigningKey::fromArray($v);
                }
            }
        }

        return new self(
            events: $events,
            conversationKeys: $convKeys,
            errors: $errors,
            unverifiedKeyChanges: $unverified,
            undecryptableKeyChanges: $undecryptable,
            rejectedSigningKeys: $rejected,
            missingSigningKeys: $missing,
        );
    }
}
