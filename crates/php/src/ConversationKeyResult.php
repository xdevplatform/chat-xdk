<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

use XDevPlatform\ChatXdk\Internal\Native;

final class ConversationKeyResult
{
    /**
     * @param array<string, string> $keys Version => raw 32-byte binary key
     * @param array<string, array<string, string>> $keysByConversation Conversation ID => (version => raw 32-byte key)
     * @param array<string, string> $latestVersions Conversation ID => latest key version
     */
    public function __construct(
        public readonly array $keys,
        public readonly array $keysByConversation,
        public readonly ?string $latestVersion,
        public readonly array $latestVersions,
    ) {}

    /**
     * @param array<string, mixed>|null $data
     */
    public static function fromArray(?array $data): self
    {
        $data = $data ?? [];
        $keys = self::parseKeyMap($data['keys'] ?? null);

        $keysByConv = [];
        if (isset($data['keys_by_conversation']) && is_array($data['keys_by_conversation'])) {
            foreach ($data['keys_by_conversation'] as $convId => $verMap) {
                $keysByConv[(string) $convId] = self::parseKeyMap($verMap);
            }
        }

        $latestVersions = [];
        if (isset($data['latest_versions']) && is_array($data['latest_versions'])) {
            foreach ($data['latest_versions'] as $convId => $ver) {
                $latestVersions[(string) $convId] = (string) $ver;
            }
        }

        return new self(
            keys: $keys,
            keysByConversation: $keysByConv,
            latestVersion: isset($data['latest_version']) ? (string) $data['latest_version'] : null,
            latestVersions: $latestVersions,
        );
    }

    /**
     * @return array<string, string>
     */
    private static function parseKeyMap(mixed $raw): array
    {
        $out = [];
        if (!is_array($raw)) {
            return $out;
        }
        foreach ($raw as $ver => $b64) {
            $out[(string) $ver] = Native::b64Decode((string) $b64);
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'keys' => '[REDACTED:' . count($this->keys) . ']',
            'conversations' => count($this->keysByConversation),
            'latestVersion' => $this->latestVersion,
            'latestVersions' => $this->latestVersions,
        ];
    }
}
