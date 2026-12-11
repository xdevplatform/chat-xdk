<?php

declare(strict_types=1);

namespace ChatBot;

/**
 * Shared public-key resolver with TTL caching and failure drop-on-error.
 */
final class SharedPublicKeys
{
    public const DEFAULT_TTL_SECONDS = 300.0;

    /** @var callable(string): (?list<array<string, mixed>>) */
    private mixed $fetcher;
    /** @var callable(): float */
    private mixed $clock;
    /** @var array<string, array{expires: float, value: list<array<string, mixed>>}> */
    private array $cache = [];

    /**
     * @param callable(string): (?list<array<string, mixed>>) $fetcher
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        callable $fetcher,
        private readonly float $ttlSeconds = self::DEFAULT_TTL_SECONDS,
        ?callable $clock = null,
    ) {
        $this->fetcher = $fetcher;
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    /**
     * @param list<string> $userIds
     * @return array<string, list<array<string, mixed>>>
     */
    public function resolve(array $userIds): array
    {
        $out = [];
        foreach ($userIds as $userId) {
            $records = $this->lookUp($userId);
            if ($records !== null) {
                $out[$userId] = $records;
            }
        }
        return $out;
    }

    /**
     * Evict cached entries for $userIds so the next resolve() fetches fresh
     * records from the X API.
     *
     * @param list<string> $userIds
     */
    public function invalidate(array $userIds): void
    {
        foreach ($userIds as $userId) {
            unset($this->cache[(string) $userId]);
        }
    }

    /**
     * @return list<array<string, mixed>>|null
     */
    private function lookUp(string $userId): ?array
    {
        $now = ($this->clock)();
        if (isset($this->cache[$userId]) && $this->cache[$userId]['expires'] > $now) {
            return $this->cache[$userId]['value'];
        }

        foreach ($this->cache as $k => $entry) {
            if ($entry['expires'] <= $now) {
                unset($this->cache[$k]);
            }
        }

        try {
            $records = ($this->fetcher)($userId);
            if ($records !== null) {
                $this->cache[$userId] = [
                    'expires' => $now + $this->ttlSeconds,
                    'value' => $records,
                ];
            }
            return $records;
        } catch (\Throwable $e) {
            unset($this->cache[$userId]);
            error_log("public_keys_fetch_failed user={$userId} err={$e->getMessage()}");
            return null;
        }
    }
}

/**
 * Keeps one ChatCore per signed-in user, all sharing one public-key resolver.
 */
final class UserChats
{
    /** @var callable */
    private mixed $resolvePublicKeys;

    /** @var array<string, ChatCore> */
    private array $chats = [];

    public function __construct(callable $resolvePublicKeys)
    {
        $this->resolvePublicKeys = $resolvePublicKeys;
    }

    public function chatFor(string $userId, string $privateKeysB64, string $signingKeyVersion): ChatCore
    {
        if (!isset($this->chats[$userId])) {
            $core = new ChatCore();
            try {
                $core->loadKeys($privateKeysB64, $signingKeyVersion);
                $core->setIdentity($userId);
                $core->resolvePublicKeysWith($this->resolvePublicKeys);
            } catch (\Throwable $e) {
                $core->close();
                throw $e;
            }
            $this->chats[$userId] = $core;
        }
        return $this->chats[$userId];
    }

    public function close(string $userId): void
    {
        if (isset($this->chats[$userId])) {
            $this->chats[$userId]->close();
            unset($this->chats[$userId]);
        }
    }

    public function closeAll(): void
    {
        foreach ($this->chats as $core) {
            $core->close();
        }
        $this->chats = [];
    }
}
