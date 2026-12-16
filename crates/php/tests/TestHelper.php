<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk\Tests;

use XDevPlatform\ChatXdk\ActionSignature;
use XDevPlatform\ChatXdk\Chat;
use XDevPlatform\ChatXdk\ChatXdkUtilities;
use XDevPlatform\ChatXdk\ConnectedApp;
use XDevPlatform\ChatXdk\EncryptMessageParams;

final class TestHelper
{
    public const GROUP = 'g900';

    public static function b64Decode(string $str): string
    {
        $pad = (4 - (strlen($str) % 4)) % 4;
        $raw = base64_decode($pad === 0 ? $str : $str . str_repeat('=', $pad), true);
        if ($raw === false) {
            throw new \RuntimeException("Invalid base64: {$str}");
        }
        return $raw;
    }

    public static function writeThriftStr(string $buf, int $fieldId, string $val): string
    {
        return $buf . pack('CnN', 11, $fieldId, strlen($val)) . $val;
    }

    public static function writeThriftI64(string $buf, int $fieldId, int $val): string
    {
        return $buf . pack('CnJ', 10, $fieldId, $val);
    }

    public static function deliverEvent(string $eventB64, string $sequenceId, ?int $createdAtMsec = null): string
    {
        $prefix = self::writeThriftStr('', 1, $sequenceId);
        if ($createdAtMsec !== null) {
            $prefix = self::writeThriftI64($prefix, 6, $createdAtMsec);
        }
        return ChatXdkUtilities::bytesToBase64($prefix . self::b64Decode($eventB64));
    }

    public static function deliverAction(
        ActionSignature $action,
        string $senderId,
        string $conversationId,
        string $sequenceId,
        ?int $createdAtMsec = null,
    ): string {
        $sig = $action->messageEventSignature;
        $sigBuf = '';
        if ($sig->signature !== '') {
            $sigBuf = self::writeThriftStr($sigBuf, 1, $sig->signature);
        }
        if ($sig->publicKeyVersion !== '') {
            $sigBuf = self::writeThriftStr($sigBuf, 2, $sig->publicKeyVersion);
        }
        if ($sig->signatureVersion !== '') {
            $sigBuf = self::writeThriftStr($sigBuf, 3, $sig->signatureVersion);
        }
        if ($sig->signingPublicKey !== '') {
            $sigBuf = self::writeThriftStr($sigBuf, 4, $sig->signingPublicKey);
        }
        if ($sig->thirdPartyAppSignature !== null) {
            $app = $sig->thirdPartyAppSignature;
            $appBuf = '';
            if ($app->clientApplicationId !== null) {
                $appBuf = self::writeThriftStr($appBuf, 1, $app->clientApplicationId);
            }
            if ($app->ownerUserId !== null) {
                $appBuf = self::writeThriftStr($appBuf, 2, $app->ownerUserId);
            }
            $appBuf = self::writeThriftStr($appBuf, 3, $app->signature);
            $appBuf = self::writeThriftStr($appBuf, 4, $app->publicKeyVersion);
            $appBuf = self::writeThriftStr($appBuf, 5, $app->signatureVersion);
            $appBuf .= "\x00";
            $sigBuf .= pack('Cn', 12, 6) . $appBuf;
        }
        $sigBuf .= "\x00";

        $evt = '';
        $evt = self::writeThriftStr($evt, 1, $sequenceId);
        $evt = self::writeThriftStr($evt, 2, $action->messageId);
        $evt = self::writeThriftStr($evt, 3, $senderId);
        $evt = self::writeThriftStr($evt, 4, $conversationId);
        if ($createdAtMsec !== null) {
            $evt = self::writeThriftI64($evt, 6, $createdAtMsec);
        }
        $evt .= pack('Cn', 12, 7) . self::b64Decode($action->encodedMessageEventDetail);
        $evt .= pack('Cn', 12, 9) . $sigBuf;
        $evt .= "\x00";

        return ChatXdkUtilities::bytesToBase64($evt);
    }

    public static function sentMessage(
        Party $sender,
        string $conversationId,
        KeyChange $kc,
        string $text,
        string $sequenceId = '2100000000000000001',
    ): string {
        $payload = $sender->chat->encryptMessage(new EncryptMessageParams(
            conversationId: $conversationId,
            text: $text,
            senderId: $sender->userId,
            signingKeyVersion: $sender->keyVersion,
            conversationKey: $kc->key,
            conversationKeyVersion: $kc->version,
        ));
        return self::deliverEvent($payload->eventB64, $sequenceId);
    }

    public static function signs(Chat $chat, ActionSignature $sig, string $payload): bool
    {
        return $chat->verify(
            $sig->messageEventSignature->signingPublicKey,
            self::b64Decode($sig->messageEventSignature->signature),
            $payload,
        );
    }

    /**
     * @param list<ConnectedApp> $apps
     * @return array{version: string, signature: string}
     */
    public static function signConnectedAppsBinding(Party $user, array $apps, string $version = '1'): array
    {
        $sorted = $apps;
        usort($sorted, static fn (ConnectedApp $a, ConnectedApp $b): int => strcmp($a->clientAppId, $b->clientAppId));
        $parts = ['ConnectedAppsBinding', $user->userId, $user->keyVersion, $version];
        foreach ($sorted as $app) {
            $parts[] = "{$app->clientAppId}:{$app->ownerId}:{$app->publicKeyVersion}:{$app->publicKey}:{$app->signingPublicKey}";
        }
        $payload = implode(',', $parts);
        $sig = $user->chat->sign($payload);
        return [
            'version' => $version,
            'signature' => ChatXdkUtilities::bytesToBase64($sig),
        ];
    }

    /**
     * @template T of \Throwable
     * @param class-string<T> $class
     * @return T
     */
    public static function expectThrows(string $class, callable $fn): \Throwable
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            if ($e instanceof $class) {
                return $e;
            }
            throw new \RuntimeException(
                sprintf('Expected %s, got %s: %s', $class, get_class($e), $e->getMessage()),
                0,
                $e,
            );
        }
        throw new \RuntimeException("Expected {$class} to be thrown, but nothing was thrown");
    }

    /**
     * Run $fn the way an application that turns deprecations into exceptions runs the SDK.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    public static function withDeprecationsAsExceptions(callable $fn): mixed
    {
        set_error_handler(
            static function (int $severity, string $message, string $file, int $line): never {
                throw new \ErrorException($message, 0, $severity, $file, $line);
            },
            \E_DEPRECATED | \E_USER_DEPRECATED,
        );
        try {
            return $fn();
        } finally {
            restore_error_handler();
        }
    }

    /**
     * @return array<string, mixed>
     */
    public static function loadVectors(): array
    {
        $path = dirname(__DIR__, 3) . '/tests/fixtures/sdk_vectors.json';
        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new \RuntimeException("Unable to read {$path}");
        }
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode($raw, true, 512, \JSON_THROW_ON_ERROR);
        return $decoded;
    }

    public static function newChatWithCustomSwitchEndpoint(
        string $endpoint,
        int $timeoutMs = 2000,
        int $refreshMs = 300_000,
        ?string $juiceboxConfig = null,
    ): Chat {
        $ref = new \ReflectionMethod(Chat::class, 'createWithCustomSwitchEndpoint');
        /** @var Chat $chat */
        $chat = $ref->invoke(null, $juiceboxConfig, $endpoint, $timeoutMs, $refreshMs);
        return $chat;
    }
}
