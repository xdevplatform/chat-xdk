<?php

declare(strict_types=1);

namespace ChatBot;

/**
 * Minimal X API HTTP client for /2/chat/* and /2/users/{id}/public_keys.
 */
final class XApi
{
    public function __construct(
        private readonly string $accessToken,
        private readonly string $baseUrl = 'https://api.x.com',
    ) {}

    /**
     * @return list<array<string, mixed>>
     */
    public function getPublicKeys(string $userId): array
    {
        $res = $this->request('GET', "/2/users/{$userId}/public_keys");
        return isset($res['data']) && is_array($res['data']) ? $res['data'] : [];
    }

    /**
     * @return array<string, mixed>
     */
    public function getConversations(): array
    {
        return $this->request('GET', '/2/chat/conversations');
    }

    /**
     * @return array<string, mixed>
     */
    public function getConversationEvents(string $restConversationId): array
    {
        return $this->request('GET', "/2/chat/conversations/{$restConversationId}");
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, mixed>
     */
    public function sendMessage(string $restConversationId, array $body): array
    {
        return $this->request('POST', "/2/chat/conversations/{$restConversationId}/messages", $body);
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $body = null): array
    {
        $url = rtrim($this->baseUrl, '/') . $path;
        $ch = curl_init($url);
        if ($ch === false) {
            throw new \RuntimeException("Failed to initialize cURL for {$url}");
        }

        $headers = [
            'Authorization: Bearer ' . $this->accessToken,
            'Accept: application/json',
        ];

        $opts = [
            \CURLOPT_RETURNTRANSFER => true,
            \CURLOPT_CUSTOMREQUEST => $method,
            \CURLOPT_TIMEOUT => 30,
        ];

        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
            $opts[\CURLOPT_POSTFIELDS] = json_encode($body, \JSON_THROW_ON_ERROR);
        }
        $opts[\CURLOPT_HTTPHEADER] = $headers;
        curl_setopt_array($ch, $opts);

        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, \CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        if (!is_string($raw)) {
            throw new \RuntimeException("HTTP error for {$method} {$path}: {$err}");
        }
        if ($status < 200 || $status >= 300) {
            throw new \RuntimeException("HTTP {$status} for {$method} {$path}: {$raw}");
        }
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($raw, true, 512, \JSON_THROW_ON_ERROR);
        return $decoded;
    }
}
