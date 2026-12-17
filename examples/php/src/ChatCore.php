<?php

declare(strict_types=1);

namespace ChatBot;

use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\ConversationArchiveParams;
use XDevPlatform\ChatXdk\ConversationKeyChangeParams;
use XDevPlatform\ChatXdk\DecryptEventParams;
use XDevPlatform\ChatXdk\DecryptEventsParams;
use XDevPlatform\ChatXdk\DecryptEventsResult;
use XDevPlatform\ChatXdk\EncryptMessageParams;
use XDevPlatform\ChatXdk\EncryptReplyParams;
use XDevPlatform\ChatXdk\ImportKeysParams;
use XDevPlatform\ChatXdk\PreparedAction;
use XDevPlatform\ChatXdk\PreparedConversationChange;
use XDevPlatform\ChatXdk\RecoverSendParams;
use XDevPlatform\ChatXdk\SendPayload;
use XDevPlatform\ChatXdk\SendProblem;
use XDevPlatform\ChatXdk\SendRecovery;
use XDevPlatform\ChatXdk\SetIdentityParams;

/**
 * Thin crypto core wrapping XDevPlatform\ChatXdk\Chat (offline-testable).
 */
final class ChatCore
{
    private Chat $chat;
    private string $signingKeyVersion = '';

    public function __construct()
    {
        $this->chat = new Chat();
    }

    public function loadKeys(string $privateKeysB64, string $signingKeyVersion): void
    {
        $raw = ChatXdkUtilities::base64ToBytes($privateKeysB64);
        $this->chat->importKeys(new ImportKeysParams(
            keys: $raw,
            signingKeyVersion: $signingKeyVersion,
        ));
        $this->signingKeyVersion = $signingKeyVersion;
    }

    public function setIdentity(string $userId, ?string $signingKeyVersion = null): void
    {
        $ver = $signingKeyVersion ?? $this->signingKeyVersion;
        $this->signingKeyVersion = $ver;
        $this->chat->setIdentity(new SetIdentityParams(
            userId: $userId,
            signingKeyVersion: $ver,
        ));
        $this->chat->setCacheKeys(true);
    }

    /**
     * @param callable(string): (?list<array<string, mixed>>) $fetcher
     */
    public function fetchPublicKeysWith(callable $fetcher): void
    {
        $this->resolvePublicKeysWith(static function (array $userIds) use ($fetcher): array {
            $out = [];
            foreach ($userIds as $uid) {
                try {
                    $records = $fetcher($uid);
                    if ($records !== null) {
                        $out[$uid] = $records;
                    }
                } catch (\Throwable $e) {
                    error_log("public_keys_fetch_failed user={$uid} err={$e->getMessage()}");
                }
            }
            return $out;
        });
    }

    public function resolvePublicKeysWith(callable $resolver): void
    {
        $this->chat->setResolvePublicKeys($resolver);
    }

    public function fetchConversationKeysWith(callable $resolver): void
    {
        $this->chat->setResolveConversationKeys($resolver);
    }

    public function setCacheKeys(bool $enabled): void
    {
        $this->chat->setCacheKeys($enabled);
    }

    /**
     * @param list<string>|null $memberIds
     */
    public function recoverSend(string $conversationId, SendProblem $problem, ?array $memberIds = null): SendRecovery
    {
        return $this->chat->recoverSend(new RecoverSendParams(
            conversationId: $conversationId,
            problem: $problem,
            memberIds: $memberIds,
        ));
    }

    /**
     * @param list<string> $rawEvents
     * @param list<\XDevPlatform\ChatXdk\SigningKeyEntry>|null $signingKeys
     */
    public function decryptEvents(array $rawEvents, ?array $signingKeys = null): DecryptEventsResult
    {
        return $this->chat->decryptEvents(new DecryptEventsParams(
            events: $rawEvents,
            signingKeys: $signingKeys,
        ));
    }

    /**
     * @param array<string, string>|null $conversationKeys
     * @param list<\XDevPlatform\ChatXdk\SigningKeyEntry>|null $signingKeys
     * @return array<string, mixed>
     */
    public function decryptEvent(
        string $eventB64,
        ?array $conversationKeys = null,
        ?array $signingKeys = null,
    ): array {
        return $this->chat->decryptEvent(new DecryptEventParams(
            eventB64: $eventB64,
            conversationKeys: $conversationKeys,
            signingKeys: $signingKeys,
        ));
    }

    public function encryptMessage(string $conversationId, string $text): SendPayload
    {
        return $this->chat->encryptMessage(new EncryptMessageParams(
            conversationId: $conversationId,
            text: $text,
        ));
    }

    /**
     * @param string|list<string> $replyToEvents
     */
    public function encryptReply(string $conversationId, string $text, string|array $replyToEvents): SendPayload
    {
        $events = is_array($replyToEvents) ? $replyToEvents : [$replyToEvents];
        return $this->chat->encryptReply(new EncryptReplyParams(
            conversationId: $conversationId,
            text: $text,
            replyToEvents: $events,
        ));
    }

    /**
     * @param list<\XDevPlatform\ChatXdk\PublicKeyInput>|null $publicKeys
     * @param list<string>|null $memberIds
     */
    public function prepareConversationKeyChange(
        ?string $conversationId = null,
        ?array $publicKeys = null,
        ?array $memberIds = null,
    ): PreparedConversationChange {
        return $this->chat->prepareConversationKeyChange(new ConversationKeyChangeParams(
            publicKeys: $publicKeys,
            conversationId: $conversationId,
            memberIds: $memberIds,
        ));
    }

    public function prepareConversationArchive(string $conversationId, bool $archived): PreparedAction
    {
        return $this->chat->prepareConversationArchive(new ConversationArchiveParams(
            conversationId: $conversationId,
            archived: $archived,
        ));
    }

    public function verify(string $publicKeyB64, string $signature, string $data): bool
    {
        return $this->chat->verify($publicKeyB64, $signature, $data);
    }

    public function close(): void
    {
        $this->chat->close();
    }
}
