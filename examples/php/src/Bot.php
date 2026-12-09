<?php

declare(strict_types=1);

namespace ChatBot;

/**
 * Simple poll-and-echo loop demonstrating ChatCore + XApi.
 */
final class Bot
{
    /** @var array<string, true> */
    private array $seenMessageIds = [];

    public function __construct(
        private readonly ChatCore $core,
        private readonly XApi $api,
        private readonly string $userId,
    ) {}

    public function pollOnce(): void
    {
        $conversations = $this->api->getConversations();
        foreach ($conversations['data'] ?? [] as $conv) {
            $convId = (string) ($conv['id'] ?? '');
            if ($convId === '') {
                continue;
            }
            $restId = str_replace(':', '-', $convId);
            $page = $this->api->getConversationEvents($restId);
            $rawEvents = [];
            foreach ($page['meta']['conversation_key_events'] ?? [] as $ev) {
                if (isset($ev['encoded_event'])) {
                    $rawEvents[] = (string) $ev['encoded_event'];
                }
            }
            foreach ($page['data'] ?? [] as $ev) {
                if (isset($ev['encoded_event'])) {
                    $rawEvents[] = (string) $ev['encoded_event'];
                }
            }
            if ($rawEvents === []) {
                continue;
            }

            $batch = $this->core->decryptEvents($rawEvents);
            foreach ($batch->events as $decrypted) {
                $ev = $decrypted->event;
                if (($ev['type'] ?? null) !== 'Message') {
                    continue;
                }
                $msgId = (string) ($ev['message_id'] ?? '');
                $senderId = (string) ($ev['sender_id'] ?? '');
                if ($msgId === '' || $senderId === $this->userId || isset($this->seenMessageIds[$msgId])) {
                    continue;
                }
                $this->seenMessageIds[$msgId] = true;
                $text = (string) ($ev['content']['text'] ?? '');
                if ($text === '' || $decrypted->originalB64 === null) {
                    continue;
                }
                $reply = $this->core->encryptReply($convId, "echo: {$text}", $decrypted->originalB64);
                $this->api->sendMessage($reply->restConversationId, $reply->requestBody);
            }
        }
    }
}
