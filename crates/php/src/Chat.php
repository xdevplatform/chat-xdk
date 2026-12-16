<?php

declare(strict_types=1);

namespace XDevPlatform\ChatXdk;

use XDevPlatform\ChatXdk\Internal\FeatureFetch;
use XDevPlatform\ChatXdk\Internal\Native;

/**
 * The X Chat encryption SDK (PHP ext-ffi -> chat_xdk_ffi -> chat-xdk-core).
 *
 * Wraps chat-xdk-core for key generation, Juicebox key storage, conversation
 * key management, event decryption, message/file encryption, and signed group
 * and 1:1 actions in both direct and connected-app modes.
 *
 * Always call close() when finished (or let __destruct() release it) to free
 * native resources and zeroize keys in memory.
 */
final class Chat
{
    private ?\FFI\CData $handle = null;

    /** @var (callable(list<string>): (array<string, list<PublicKeyRecord|array<string, mixed>>|null>|null))|null */
    private mixed $publicKeyResolver = null;

    /** @var (callable(string, list<string>): (list<ConversationKeyRecord|array<string, mixed>>|null))|null */
    private mixed $conversationKeyResolver = null;

    /**
     * Create a Chat SDK instance.
     *
     * Pass null for a chat without a Juicebox config (keys managed via
     * importKeys() / generateKeypairs() or supplied later via updateConfig()).
     * Pass the Juicebox configuration JSON returned by the X API to use
     * setup(), unlock(), changePin(), and delete().
     */
    public function __construct(?string $juiceboxConfigJson = null)
    {
        $this->initInternal($juiceboxConfigJson, null, null, null);
    }

    /**
     * Internal factory for feature-switch tests; not part of the public API.
     */
    private static function createWithCustomSwitchEndpoint(
        ?string $juiceboxConfigJson,
        string $endpoint,
        int $timeoutMs,
        int $refreshMs,
    ): self {
        $ref = new \ReflectionClass(self::class);
        /** @var self $chat */
        $chat = $ref->newInstanceWithoutConstructor();
        $chat->initInternal($juiceboxConfigJson, $endpoint, $timeoutMs, $refreshMs);
        return $chat;
    }

    public function __destruct()
    {
        $this->close();
    }

    public function isClosed(): bool
    {
        return $this->handle === null;
    }

    public function close(): void
    {
        if ($this->handle === null) {
            return;
        }
        $h = $this->handle;
        $this->handle = null;
        if (!\FFI::isNull($h)) {
            Native::ffi()->chat_xdk_free($h);
        }
    }

    public function isUnlocked(): bool
    {
        return Native::consumeBool(Native::ffi()->chat_xdk_is_unlocked($this->requireHandle()));
    }

    public function hasIdentityKey(): bool
    {
        return Native::consumeBool(Native::ffi()->chat_xdk_has_identity_key($this->requireHandle()));
    }

    public function setRejectUnverified(bool $reject): void
    {
        Native::consume(Native::ffi()->chat_xdk_set_reject_unverified($this->requireHandle(), $reject ? 1 : 0));
    }

    public function setIdentity(SetIdentityParams $params): void
    {
        $doc = [
            'user_id' => $params->userId,
            'signing_key_version' => $params->signingKeyVersion,
        ];
        if ($params->clientAppId !== null) {
            $doc['client_app_id'] = $params->clientAppId;
        }
        $h = $this->requireHandle();
        Native::consume(Native::ffi()->chat_xdk_set_identity($h, Native::cstr(Native::jsonEncode($doc))));
        FeatureFetch::start($h);
    }

    public function setCacheKeys(bool $enabled): void
    {
        Native::consume(Native::ffi()->chat_xdk_set_cache_keys($this->requireHandle(), $enabled ? 1 : 0));
    }

    /**
     * @param list<SigningKeyEntry> $keys
     */
    public function setSigningKeys(array $keys): void
    {
        $json = Native::jsonEncode($this->serializeSigningKeys($keys));
        Native::consume(Native::ffi()->chat_xdk_set_signing_keys($this->requireHandle(), Native::cstr($json)));
    }

    /**
     * @param list<SigningKeyEntry> $keys
     */
    public function addSigningKeys(array $keys): void
    {
        $json = Native::jsonEncode($this->serializeSigningKeys($keys));
        Native::consume(Native::ffi()->chat_xdk_add_signing_keys($this->requireHandle(), Native::cstr($json)));
    }

    /**
     * Add users' public keys keyed by user_id, in the shape returned by
     * GET /2/users/{id}/public_keys. Passing null adds nothing.
     *
     * @param array<string, list<PublicKeyRecord|array<string, mixed>>|null>|null $records
     */
    public function addPublicKeys(?array $records): void
    {
        $h = $this->requireHandle();
        if ($records === null) {
            return;
        }
        $serialized = [];
        foreach ($records as $userId => $list) {
            if ($list === null) {
                $serialized[(string) $userId] = null;
            } else {
                $serialized[(string) $userId] = array_values(array_map(
                    static fn (PublicKeyRecord|array $r): array => $r instanceof PublicKeyRecord ? $r->toArray() : $r,
                    $list,
                ));
            }
        }
        $json = Native::jsonEncode((object) $serialized);
        Native::consume(Native::ffi()->chat_xdk_add_public_keys($h, Native::cstr($json)));
    }

    /**
     * Return user IDs whose public keys a decryptEvents() result lacked,
     * once each in batch order.
     *
     * @return list<string>
     */
    public function missingPublicKeys(DecryptEventsResult $result): array
    {
        $missing = [];
        foreach ($result->missingSigningKeys as $idx => $entry) {
            $missing[(string) $idx] = $entry->toArray();
        }
        $json = Native::jsonEncode((object) $missing);
        $raw = Native::consume(Native::ffi()->chat_xdk_missing_public_keys($this->requireHandle(), Native::cstr($json)));
        return $this->parseUserIds($raw);
    }

    /**
     * Set the hook that fetches other users' public keys, or remove it with null.
     * Setting a resolver enables the conversation-key cache (setCacheKeys(true)).
     *
     * @param (callable(list<string>): (array<string, list<PublicKeyRecord|array<string, mixed>>|null>|null))|null $resolver
     */
    public function setResolvePublicKeys(?callable $resolver): void
    {
        $h = $this->requireHandle();
        if ($resolver !== null) {
            Native::consume(Native::ffi()->chat_xdk_set_cache_keys($h, 1));
        }
        $this->publicKeyResolver = $resolver;
    }

    /**
     * Set the hook that fetches conversation keys, or remove it with null.
     * Receives (string $conversationId, list<string> $keyVersions) where
     * $conversationId is already in REST form ("A-B" for 1:1, "g..." for groups).
     *
     * @param (callable(string, list<string>): (list<ConversationKeyRecord|array<string, mixed>>|null))|null $resolver
     */
    public function setResolveConversationKeys(?callable $resolver): void
    {
        $h = $this->requireHandle();
        if ($resolver !== null) {
            Native::consume(Native::ffi()->chat_xdk_set_cache_keys($h, 1));
        }
        $this->conversationKeyResolver = $resolver;
    }

    /**
     * Verify and store conversation key records.
     *
     * @param list<ConversationKeyRecord|array<string, mixed>>|ConversationKeyRecord|null $records
     */
    public function addConversationKeys(array|ConversationKeyRecord|null $records): void
    {
        $list = $this->normalizeConversationKeyRecords($records);
        if ($list === []) {
            return;
        }
        $this->resolveSignerPublicKeysForRecords($list);
        $json = Native::jsonEncode($list);
        Native::consume(Native::ffi()->chat_xdk_add_conversation_keys($this->requireHandle(), Native::cstr($json)));
    }

    public function recoverSend(RecoverSendParams $params): SendRecovery
    {
        $plan = $this->conversationKeyFetchPlan([
            'kind' => 'for_recovery',
            'params' => $this->buildRecoverSendDoc($params, null, null),
        ]);

        $resolvedKeys = null;
        if (is_array($plan) && !empty($plan['fetch_conversation_keys'])) {
            if ($this->conversationKeyResolver === null) {
                throw new InvalidStateException(
                    'cannot recover from conversation_key_out_of_date without conversation_keys or a setResolveConversationKeys hook'
                );
            }
            $fetched = ($this->conversationKeyResolver)((string) ($plan['conversation_id'] ?? ''), []);
            $resolvedKeys = $this->normalizeConversationKeyRecords($fetched);
        }

        $effectiveKeys = $resolvedKeys ?? $this->normalizeConversationKeyRecords($params->conversationKeys);
        if (
            is_array($plan)
            && ($plan['problem'] ?? null) === SendProblem::ConversationKeyOutOfDate->value
            && $effectiveKeys !== []
        ) {
            $this->resolveSignerPublicKeysForRecords($effectiveKeys);
        }

        $resolvedPublicKeys = null;
        $needPk = is_array($plan) && isset($plan['fetch_public_keys']) && is_array($plan['fetch_public_keys'])
            ? array_values(array_map('strval', $plan['fetch_public_keys']))
            : [];
        if ($needPk !== []) {
            if ($this->publicKeyResolver === null) {
                if ($params->publicKeys === null) {
                    throw new InvalidStateException(
                        'cannot recover from recipient_key_changed without public_keys or a setResolvePublicKeys hook'
                    );
                }
            } else {
                $fetched = ($this->publicKeyResolver)($needPk) ?? [];
                $resolvedPublicKeys = $params->publicKeys !== null
                    ? $params->publicKeys + $fetched
                    : $fetched;
            }
        }

        $finalDoc = $this->buildRecoverSendDoc($params, $resolvedKeys, $resolvedPublicKeys);
        $raw = Native::consume(
            Native::ffi()->chat_xdk_recover_send($this->requireHandle(), Native::cstr(Native::jsonEncode($finalDoc)))
        );
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($raw);
        return SendRecovery::fromArray($decoded);
    }

    public function lock(): void
    {
        Native::consume(Native::ffi()->chat_xdk_lock($this->requireHandle()));
    }

    public function updateConfig(string $configJson): void
    {
        Native::consume(Native::ffi()->chat_xdk_update_config($this->requireHandle(), Native::cstr($configJson)));
    }

    public function setup(string $pin): PublicKeys
    {
        $h = $this->requireHandle();
        $json = Native::withBytes(
            $pin,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_setup($h, $ptr, $len)
            ),
            wipe: true,
        );
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($json);
        return PublicKeys::fromArray($decoded);
    }

    public function unlock(string $pin): void
    {
        $h = $this->requireHandle();
        Native::withBytes(
            $pin,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_unlock($h, $ptr, $len)
            ),
            wipe: true,
        );
    }

    public function delete(): void
    {
        Native::consume(Native::ffi()->chat_xdk_delete($this->requireHandle()));
    }

    public function changePin(string $oldPin, string $newPin): void
    {
        $h = $this->requireHandle();
        Native::withBytes(
            $oldPin,
            static fn (?\FFI\CData $oldPtr, int $oldLen): string => Native::withBytes(
                $newPin,
                static fn (?\FFI\CData $newPtr, int $newLen): string => Native::consume(
                    Native::ffi()->chat_xdk_change_pin($h, $oldPtr, $oldLen, $newPtr, $newLen)
                ),
                wipe: true,
            ),
            wipe: true,
        );
    }

    public function generateKeypairs(): PublicKeyRegistrationPayload
    {
        $json = Native::consume(Native::ffi()->chat_xdk_generate_keypairs($this->requireHandle()));
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($json);
        return PublicKeyRegistrationPayload::fromArray($decoded);
    }

    public function getPublicKeys(): PublicKeys
    {
        $json = Native::consume(Native::ffi()->chat_xdk_get_public_keys($this->requireHandle()));
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($json);
        return PublicKeys::fromArray($decoded);
    }

    public function getPublicKeyFingerprint(): string
    {
        return Native::consume(Native::ffi()->chat_xdk_get_public_key_fingerprint($this->requireHandle()));
    }

    public function exportKeys(): string
    {
        $b64 = Native::consume(Native::ffi()->chat_xdk_export_keys($this->requireHandle()));
        return Native::b64Decode($b64);
    }

    public function importKeys(ImportKeysParams $params): void
    {
        $meta = [];
        if ($params->signingKeyVersion !== null) {
            $meta['signing_key_version'] = $params->signingKeyVersion;
        }
        $json = Native::jsonEncode((object) $meta);
        $h = $this->requireHandle();
        Native::withBytes(
            $params->keys,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_import_keys($h, $ptr, $len, Native::cstr($json))
            ),
            wipe: true,
        );
    }

    /**
     * @param list<string> $events
     */
    public function extractConversationKeys(array $events): ConversationKeyResult
    {
        $json = Native::jsonEncode(array_values($events));
        $resultJson = Native::consume(
            Native::ffi()->chat_xdk_extract_conversation_keys($this->requireHandle(), Native::cstr($json))
        );
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return ConversationKeyResult::fromArray($decoded);
    }

    /**
     * Decrypt a single webhook event. Throws on failure.
     *
     * @return array<string, mixed>
     */
    public function decryptEvent(DecryptEventParams $params): array
    {
        $doc = [
            'event_b64' => $params->eventB64,
            'conversation_keys' => (object) $this->encodeConversationKeys($params->conversationKeys),
        ];
        if ($params->signingKeys !== null) {
            $doc['signing_keys'] = $this->serializeSigningKeys($params->signingKeys);
        }
        $resultJson = Native::consume(
            Native::ffi()->chat_xdk_decrypt_event($this->requireHandle(), Native::cstr(Native::jsonEncode($doc)))
        );
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return $decoded;
    }

    /**
     * Batch-decrypt events, self-extracting conversation keys from KeyChange events.
     */
    public function decryptEvents(DecryptEventsParams $params): DecryptEventsResult
    {
        $result = $this->decryptEventsOnce($params);
        for ($pass = 0; $pass < 2; $pass++) {
            $fetched = false;
            $hasExplicitSigningKeys = $params->signingKeys !== null && $params->signingKeys !== [];
            if ($this->publicKeyResolver !== null && !$hasExplicitSigningKeys) {
                $missing = $this->missingPublicKeys($result);
                if ($missing !== []) {
                    $resolved = ($this->publicKeyResolver)($missing);
                    if ($resolved !== null) {
                        $this->addPublicKeys($resolved);
                    }
                    $fetched = true;
                }
            }
            if ($this->conversationKeyResolver !== null && $params->events !== []) {
                $missingKeys = $this->conversationKeyFetchPlan([
                    'kind' => 'for_events',
                    'events' => array_values($params->events),
                ]);
                if (is_array($missingKeys)) {
                    foreach ($missingKeys as $convId => $versions) {
                        $verList = is_array($versions) ? array_values(array_map('strval', $versions)) : [];
                        $records = $this->normalizeConversationKeyRecords(
                            ($this->conversationKeyResolver)((string) $convId, $verList)
                        );
                        if ($records === []) {
                            continue;
                        }
                        try {
                            $this->addConversationKeys($records);
                            $fetched = true;
                        } catch (ChatXdkException) {
                            // Invalid/tampered key records for one conversation leave other
                            // conversations unaffected and batch errors intact.
                        }
                    }
                }
            }
            if (!$fetched) {
                break;
            }
            $result = $this->decryptEventsOnce($params);
        }
        return $result;
    }

    public function prepareConversationKeyChange(ConversationKeyChangeParams $params): PreparedConversationChange
    {
        $doc = ['public_keys' => $this->serializePublicKeys($params->publicKeys)];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        if ($params->conversationId !== null) {
            $doc['conversation_id'] = $params->conversationId;
        }
        $this->putOptionalIds($doc, 'member_ids', $params->memberIds);
        $json = Native::jsonEncode($doc);
        $this->resolvePublicKeysFor('conversation_key_change', $json);
        return $this->callPrepare($json, 'chat_xdk_prepare_conversation_key_change');
    }

    public function prepareGroupMembersChange(GroupMembersChangeParams $params): PreparedConversationChange
    {
        $doc = [
            'public_keys' => $this->serializePublicKeys($params->publicKeys),
            'conversation_id' => $params->conversationId,
            'new_member_ids' => array_values($params->newMemberIds),
            'current_member_ids' => array_values($params->currentMemberIds),
            'current_admin_ids' => array_values($params->currentAdminIds),
            'current_pending_member_ids' => array_values($params->currentPendingMemberIds),
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        if ($params->currentTitle !== null) {
            $doc['current_title'] = $params->currentTitle;
        }
        if ($params->currentAvatarUrl !== null) {
            $doc['current_avatar_url'] = $params->currentAvatarUrl;
        }
        if ($params->currentDescription !== null) {
            $doc['current_description'] = $params->currentDescription;
        }
        if ($params->currentTtlMsec !== null) {
            $doc['current_ttl_msec'] = $params->currentTtlMsec;
        }
        if ($params->currentScreenCaptureBlockingEnabled !== null) {
            $doc['current_screen_capture_blocking_enabled'] = $params->currentScreenCaptureBlockingEnabled;
        }
        $json = Native::jsonEncode($doc);
        $this->resolvePublicKeysFor('group_members_change', $json);
        return $this->callPrepare($json, 'chat_xdk_prepare_group_members_change');
    }

    public function prepareGroupCreate(GroupCreateParams $params): PreparedConversationChange
    {
        $doc = [
            'public_keys' => $this->serializePublicKeys($params->publicKeys),
            'conversation_id' => $params->conversationId,
            'member_ids' => array_values($params->memberIds),
            'admin_ids' => array_values($params->adminIds),
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        if ($params->title !== null) {
            $doc['title'] = $params->title;
        }
        if ($params->ttlMsec !== null) {
            $doc['ttl_msec'] = $params->ttlMsec;
        }
        $json = Native::jsonEncode($doc);
        $this->resolvePublicKeysFor('group_create', $json);
        return $this->callPrepare($json, 'chat_xdk_prepare_group_create');
    }

    public function prepareGroupMembersRemove(GroupMembersRemoveParams $params): PreparedConversationChange
    {
        $doc = [
            'public_keys' => $this->serializePublicKeys($params->publicKeys),
            'conversation_id' => $params->conversationId,
            'user_ids' => array_values($params->userIds),
        ];
        $this->putOptionalIds($doc, 'remaining_member_ids', $params->remainingMemberIds);
        if ($params->title !== null) {
            $doc['title'] = $params->title;
        }
        if ($params->description !== null) {
            $doc['description'] = $params->description;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        $json = Native::jsonEncode($doc);
        $this->resolvePublicKeysFor('group_members_remove', $json);
        return $this->callPrepare($json, 'chat_xdk_prepare_group_members_remove');
    }

    public function prepareMessageDelete(MessageDeleteParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'sequence_ids' => array_values($params->sequenceIds),
            'delete_for_all' => $params->deleteForAll,
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_message_delete');
    }

    public function prepareMarkConversationRead(MarkConversationReadParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'seen_until_sequence_id' => $params->seenUntilSequenceId,
        ];
        if ($params->seenAtMsec !== null) {
            $doc['seen_at_msec'] = $params->seenAtMsec;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_mark_conversation_read');
    }

    public function prepareGroupLeave(GroupLeaveParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = ['conversation_id' => $params->conversationId];
        if ($params->promoteAdminId !== null) {
            $doc['promote_admin_id'] = $params->promoteAdminId;
        }
        if ($params->conversationKeyVersion !== null) {
            $doc['conversation_key_version'] = $params->conversationKeyVersion;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_leave');
    }

    public function prepareGroupTitleChange(GroupTitleChangeParams $params): PreparedGroupMetadataChange
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
        }
        $doc = [
            'conversation_id' => $params->conversationId,
            'new_title' => $params->newTitle,
        ];
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        return $this->callMetadataChange(Native::jsonEncode($doc), 'chat_xdk_prepare_group_title_change');
    }

    public function prepareGroupAvatarChange(GroupAvatarChangeParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        if ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '') {
            $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
        }
        $doc = [
            'conversation_id' => $params->conversationId,
            'new_avatar_url' => $params->newAvatarUrl,
        ];
        if ($params->conversationKeyVersion !== null && $params->conversationKeyVersion !== '') {
            $doc['conversation_key_version'] = $params->conversationKeyVersion;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_avatar_change');
    }

    public function prepareGroupDescriptionChange(GroupDescriptionChangeParams $params): PreparedGroupMetadataChange
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
        }
        $doc = [
            'conversation_id' => $params->conversationId,
            'new_description' => $params->newDescription,
        ];
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        return $this->callMetadataChange(Native::jsonEncode($doc), 'chat_xdk_prepare_group_description_change');
    }

    public function prepareGroupAdminsAdd(GroupAdminsAddParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'user_ids' => array_values($params->userIds),
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_admins_add');
    }

    public function prepareGroupAdminsRemove(GroupAdminsRemoveParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'user_ids' => array_values($params->userIds),
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_admins_remove');
    }

    public function prepareGroupInviteEnable(GroupInviteEnableParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'invite_url' => $params->inviteUrl,
        ];
        if ($params->expiresAtMsec !== null) {
            $doc['expires_at_msec'] = $params->expiresAtMsec;
        }
        if ($params->affiliateId !== null) {
            $doc['affiliate_id'] = $params->affiliateId;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_invite_enable');
    }

    public function prepareGroupInviteDisable(GroupInviteDisableParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = ['conversation_id' => $params->conversationId];
        if ($params->disabledBy !== null) {
            $doc['disabled_by'] = $params->disabledBy;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_invite_disable');
    }

    public function prepareGroupJoinRequest(GroupJoinRequestParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = ['conversation_id' => $params->conversationId];
        if ($params->requestingUserId !== null) {
            $doc['requesting_user_id'] = $params->requestingUserId;
        }
        if ($params->token !== null) {
            $doc['token'] = $params->token;
        }
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_join_request');
    }

    public function prepareGroupJoinReject(GroupJoinRejectParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'user_ids' => array_values($params->userIds),
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_group_join_reject');
    }

    public function prepareMessageTtlChange(MessageTtlChangeParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'ttl_msec' => $params->ttlMsec,
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_message_ttl_change');
    }

    public function prepareMessageTtlRemove(MessageTtlRemoveParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = ['conversation_id' => $params->conversationId];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_message_ttl_remove');
    }

    public function prepareConversationMute(ConversationMuteParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'muted' => $params->muted,
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_conversation_mute');
    }

    public function prepareScreenCapture(ScreenCaptureParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $change = $params->change instanceof ScreenCaptureChange ? $params->change->value : $params->change;
        $doc = [
            'conversation_id' => $params->conversationId,
            'change' => $change,
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_screen_capture');
    }

    public function prepareConversationArchive(ConversationArchiveParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = [
            'conversation_id' => $params->conversationId,
            'archived' => $params->archived,
        ];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_conversation_archive');
    }

    public function prepareConversationDelete(ConversationDeleteParams $params): PreparedAction
    {
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        $doc = ['conversation_id' => $params->conversationId];
        $this->putIdentityAndKey($doc, $params->senderId, $params->signingKeyVersion, null, null);
        return $this->callAction(Native::jsonEncode($doc), 'chat_xdk_prepare_conversation_delete');
    }

    public function decryptConversationKey(string $encryptedKeyB64): string
    {
        $b64 = Native::consume(
            Native::ffi()->chat_xdk_decrypt_conversation_key($this->requireHandle(), Native::cstr($encryptedKeyB64))
        );
        return Native::b64Decode($b64);
    }

    public function decrypt(string $ciphertextB64, string $conversationKey): string
    {
        $ckB64 = Native::b64Encode($conversationKey);
        return Native::consume(
            Native::ffi()->chat_xdk_decrypt(
                $this->requireHandle(),
                Native::cstr($ciphertextB64),
                Native::cstr($ckB64),
            )
        );
    }

    public function encryptMessage(EncryptMessageParams $params): SendPayload
    {
        FeatureFetch::maybeRefresh();
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
        }
        $doc = [
            'conversation_id' => $params->conversationId,
            'text' => $params->text,
        ];
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        if ($params->entities !== null) {
            $doc['entities'] = $this->serializeEntities($params->entities);
        }
        if ($params->attachments !== null) {
            $doc['attachments'] = $this->serializeAttachments($params->attachments);
        }
        if ($params->quickReply !== null) {
            $doc['quick_reply'] = (object) $params->quickReply->toArray();
        }
        if ($params->ctas !== null) {
            $doc['ctas'] = $this->serializeCtas($params->ctas);
        }
        if ($params->shouldNotify !== null) {
            $doc['should_notify'] = $params->shouldNotify;
        }
        if ($params->ttlMsec !== null) {
            $doc['ttl_msec'] = $params->ttlMsec;
        }
        return $this->callEncrypt(Native::jsonEncode($doc), 'chat_xdk_encrypt_message');
    }

    public function encryptForward(EncryptForwardParams $params): SendPayload
    {
        FeatureFetch::maybeRefresh();
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
        }
        $doc = [
            'conversation_id' => $params->conversationId,
            'forwarded_text' => $params->forwardedText,
        ];
        if ($params->forwardedEntities !== null) {
            $doc['forwarded_entities'] = $this->serializeEntities($params->forwardedEntities);
        }
        if ($params->text !== null) {
            $doc['text'] = $params->text;
        }
        if ($params->entities !== null) {
            $doc['entities'] = $this->serializeEntities($params->entities);
        }
        if ($params->attachments !== null) {
            $doc['attachments'] = $this->serializeAttachments($params->attachments);
        }
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        if ($params->shouldNotify !== null) {
            $doc['should_notify'] = $params->shouldNotify;
        }
        if ($params->ttlMsec !== null) {
            $doc['ttl_msec'] = $params->ttlMsec;
        }
        return $this->callEncrypt(Native::jsonEncode($doc), 'chat_xdk_encrypt_forward');
    }

    public function encryptReply(EncryptReplyParams $params): SendPayload
    {
        FeatureFetch::maybeRefresh();
        $this->resolvePublicKeysForSend(conversationId: $params->conversationId, senderId: $params->senderId);
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
        }
        $doc = [
            'conversation_id' => $params->conversationId,
            'text' => $params->text,
        ];
        if ($params->replyToEvent !== null) {
            $doc['reply_to_event'] = $params->replyToEvent;
        }
        if ($params->replyToEvents !== null) {
            $doc['reply_to_events'] = array_values($params->replyToEvents);
        }
        if ($params->replyToEditEvent !== null) {
            $doc['reply_to_edit_event'] = $params->replyToEditEvent;
        }
        if ($params->replyToCkces !== null) {
            $doc['reply_to_ckces'] = array_values($params->replyToCkces);
        }
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        if ($params->replyToSequenceId !== null) {
            $doc['reply_to_sequence_id'] = $params->replyToSequenceId;
        }
        if ($params->replyToMessageId !== null) {
            $doc['reply_to_message_id'] = $params->replyToMessageId;
        }
        if ($params->replyToSenderId !== null) {
            $doc['reply_to_sender_id'] = $params->replyToSenderId;
        }
        if ($params->replyToText !== null) {
            $doc['reply_to_text'] = $params->replyToText;
        }
        if ($params->entities !== null) {
            $doc['entities'] = $this->serializeEntities($params->entities);
        }
        if ($params->attachments !== null) {
            $doc['attachments'] = $this->serializeAttachments($params->attachments);
        }
        if ($params->replyToEntities !== null) {
            $doc['reply_to_entities'] = $this->serializeEntities($params->replyToEntities);
        }
        if ($params->replyToAttachments !== null) {
            $doc['reply_to_attachments'] = $this->serializeAttachments($params->replyToAttachments);
        }
        if ($params->replyToAttachmentId !== null) {
            $doc['reply_to_attachment_id'] = $params->replyToAttachmentId;
        }
        if ($params->quickReply !== null) {
            $doc['quick_reply'] = (object) $params->quickReply->toArray();
        }
        if ($params->ctas !== null) {
            $doc['ctas'] = $this->serializeCtas($params->ctas);
        }
        if ($params->shouldNotify !== null) {
            $doc['should_notify'] = $params->shouldNotify;
        }
        if ($params->ttlMsec !== null) {
            $doc['ttl_msec'] = $params->ttlMsec;
        }
        return $this->callEncrypt(Native::jsonEncode($doc), 'chat_xdk_encrypt_reply');
    }

    public function encryptAddReaction(EncryptReactionParams $params): SendPayload
    {
        FeatureFetch::maybeRefresh();
        $this->resolvePublicKeysForSend(
            conversationId: $params->conversationId,
            targetEvent: $params->targetEvent,
            senderId: $params->senderId,
        );
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            if ($params->conversationId !== null && $params->conversationId !== '') {
                $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
            } elseif ($params->targetEvent !== null && $params->targetEvent !== '') {
                $this->resolveConversationKeyForEvent($params->targetEvent);
            }
        }
        return $this->callEncrypt($this->buildReactionJson($params), 'chat_xdk_encrypt_add_reaction');
    }

    public function encryptRemoveReaction(EncryptReactionParams $params): SendPayload
    {
        FeatureFetch::maybeRefresh();
        $this->resolvePublicKeysForSend(
            conversationId: $params->conversationId,
            targetEvent: $params->targetEvent,
            senderId: $params->senderId,
        );
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            if ($params->conversationId !== null && $params->conversationId !== '') {
                $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
            } elseif ($params->targetEvent !== null && $params->targetEvent !== '') {
                $this->resolveConversationKeyForEvent($params->targetEvent);
            }
        }
        return $this->callEncrypt($this->buildReactionJson($params), 'chat_xdk_encrypt_remove_reaction');
    }

    public function encryptEdit(EncryptEditParams $params): SendPayload
    {
        FeatureFetch::maybeRefresh();
        $this->resolvePublicKeysForSend(
            conversationId: $params->conversationId,
            targetEvent: $params->targetEvent,
            senderId: $params->senderId,
        );
        if ($params->conversationKey === null && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')) {
            if ($params->conversationId !== null && $params->conversationId !== '') {
                $this->resolveConversationKeyFor($params->conversationId, $params->senderId);
            } elseif ($params->targetEvent !== null && $params->targetEvent !== '') {
                $this->resolveConversationKeyForEvent($params->targetEvent);
            }
        }
        $doc = ['updated_text' => $params->updatedText];
        if ($params->targetEvent !== null) {
            $doc['target_event'] = $params->targetEvent;
        }
        if ($params->entities !== null) {
            $doc['entities'] = $this->serializeEntities($params->entities);
        }
        if ($params->conversationId !== null) {
            $doc['conversation_id'] = $params->conversationId;
        }
        if ($params->targetMessageSequenceId !== null) {
            $doc['target_message_sequence_id'] = $params->targetMessageSequenceId;
        }
        if ($params->targetMessageId !== null) {
            $doc['target_message_id'] = $params->targetMessageId;
        }
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        return $this->callEncrypt(Native::jsonEncode($doc), 'chat_xdk_encrypt_edit');
    }

    public function encryptFile(EncryptFileParams $params): string
    {
        if (
            $params->conversationKey === null
            && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')
            && $params->eventB64 !== ''
        ) {
            $this->resolveConversationKeyForEvent($params->eventB64);
        }
        $doc = [
            'file' => Native::b64Encode($params->file),
            'event_b64' => $params->eventB64,
            'media_hash_key' => $params->mediaHashKey,
        ];
        $this->putConversationKey($doc, $params->conversationKey, $params->conversationKeyVersion);
        return $this->callFile(Native::jsonEncode($doc), 'chat_xdk_encrypt_file');
    }

    public function decryptFile(DecryptFileParams $params): string
    {
        $doc = [
            'encrypted' => Native::b64Encode($params->encrypted),
            'event_b64' => $params->eventB64,
            'conversation_keys' => (object) $this->encodeConversationKeys($params->conversationKeys),
            'media_hash_key' => $params->mediaHashKey,
        ];
        return $this->callFile(Native::jsonEncode($doc), 'chat_xdk_decrypt_file');
    }

    public function fileEncryptor(FileEncryptorParams $params): FileEncryptor
    {
        if (
            $params->conversationKey === null
            && ($params->conversationKeyVersion === null || $params->conversationKeyVersion === '')
            && $params->eventB64 !== ''
        ) {
            $this->resolveConversationKeyForEvent($params->eventB64);
        }
        $doc = [
            'event_b64' => $params->eventB64,
            'media_hash_key' => $params->mediaHashKey,
        ];
        $this->putConversationKey($doc, $params->conversationKey, $params->conversationKeyVersion);
        return FileEncryptor::create($this->requireHandle(), Native::jsonEncode($doc));
    }

    public function fileDecryptor(FileDecryptorParams $params): FileDecryptor
    {
        $doc = [
            'event_b64' => $params->eventB64,
            'conversation_keys' => (object) $this->encodeConversationKeys($params->conversationKeys),
            'media_hash_key' => $params->mediaHashKey,
        ];
        return FileDecryptor::create($this->requireHandle(), Native::jsonEncode($doc));
    }

    public function encryptFileWithKey(EncryptFileWithKeyParams $params): string
    {
        $doc = [
            'file' => Native::b64Encode($params->file),
            'key' => Native::b64Encode($params->key),
        ];
        return $this->callFile(Native::jsonEncode($doc), 'chat_xdk_encrypt_file_with_key');
    }

    public function decryptFileWithKey(DecryptFileWithKeyParams $params): string
    {
        $doc = [
            'encrypted' => Native::b64Encode($params->encrypted),
            'key' => Native::b64Encode($params->key),
        ];
        return $this->callFile(Native::jsonEncode($doc), 'chat_xdk_decrypt_file_with_key');
    }

    public function sign(string $data): string
    {
        $h = $this->requireHandle();
        $sigB64 = Native::withBytes(
            $data,
            static fn (?\FFI\CData $ptr, int $len): string => Native::consume(
                Native::ffi()->chat_xdk_sign($h, $ptr, $len)
            ),
        );
        return Native::b64Decode($sigB64);
    }

    public function verify(string $publicKeyB64, string $signature, string $data): bool
    {
        $h = $this->requireHandle();
        $sigB64 = Native::b64Encode($signature);
        return Native::withBytes(
            $data,
            static fn (?\FFI\CData $ptr, int $len): bool => Native::consumeBool(
                Native::ffi()->chat_xdk_verify(
                    $h,
                    Native::cstr($publicKeyB64),
                    Native::cstr($sigB64),
                    $ptr,
                    $len,
                )
            ),
        );
    }

    public function verifyKeyBinding(
        string $identityPublicKeyB64,
        string $signingPublicKeyB64,
        string $identityPublicKeySignatureB64,
    ): bool {
        return Native::consumeBool(
            Native::ffi()->chat_xdk_verify_key_binding(
                $this->requireHandle(),
                Native::cstr($identityPublicKeyB64),
                Native::cstr($signingPublicKeyB64),
                Native::cstr($identityPublicKeySignatureB64),
            )
        );
    }

    public function matchesRegisteredKey(string $publicKeyB64): bool
    {
        return Native::consumeBool(
            Native::ffi()->chat_xdk_matches_registered_key(
                $this->requireHandle(),
                Native::cstr($publicKeyB64),
            )
        );
    }

    private function initInternal(
        ?string $juiceboxConfigJson,
        ?string $endpoint,
        ?int $timeoutMs,
        ?int $refreshMs,
    ): void {
        $ffi = Native::ffi();
        $out = $ffi->new('ChatHandle*');
        $cfg = $juiceboxConfigJson === null ? null : Native::cstr($juiceboxConfigJson);
        Native::consume($ffi->chat_xdk_new($cfg, \FFI::addr($out)));
        $this->handle = $out;

        if ($endpoint !== null && $timeoutMs !== null && $refreshMs !== null) {
            FeatureFetch::configure($this->handle, $endpoint, $timeoutMs, $refreshMs);
        }
        FeatureFetch::start($this->handle);
    }

    private function requireHandle(): \FFI\CData
    {
        if ($this->handle === null || \FFI::isNull($this->handle)) {
            throw new InvalidStateException('Chat is closed');
        }
        return $this->handle;
    }

    private function decryptEventsOnce(DecryptEventsParams $params): DecryptEventsResult
    {
        $doc = ['events' => array_values($params->events)];
        if ($params->signingKeys !== null) {
            $doc['signing_keys'] = $this->serializeSigningKeys($params->signingKeys);
        }
        $resultJson = Native::consume(
            Native::ffi()->chat_xdk_decrypt_events($this->requireHandle(), Native::cstr(Native::jsonEncode($doc)))
        );
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return DecryptEventsResult::fromArray($decoded);
    }

    /**
     * @param array<string, mixed> $req
     */
    private function conversationKeyFetchPlan(array $req): mixed
    {
        $raw = Native::consume(
            Native::ffi()->chat_xdk_conversation_key_fetch_plan(
                $this->requireHandle(),
                Native::cstr(Native::jsonEncode($req)),
            )
        );
        return Native::jsonDecode($raw);
    }

    /**
     * @param list<ConversationKeyRecord|array<string, mixed>>|ConversationKeyRecord|null $records
     * @return list<array<string, mixed>>
     */
    private function normalizeConversationKeyRecords(array|ConversationKeyRecord|null $records): array
    {
        if ($records === null) {
            return [];
        }
        if ($records instanceof ConversationKeyRecord) {
            return [$records->toArray()];
        }
        $out = [];
        foreach ($records as $r) {
            if ($r instanceof ConversationKeyRecord) {
                $out[] = $r->toArray();
            } elseif (is_array($r)) {
                $out[] = $r;
            } else {
                throw new \TypeError('Expected ConversationKeyRecord or array');
            }
        }
        return $out;
    }

    /**
     * @param list<array<string, mixed>> $recordsList
     */
    private function resolveSignerPublicKeysForRecords(array $recordsList): void
    {
        if ($this->publicKeyResolver === null || $recordsList === []) {
            return;
        }
        $missing = $this->conversationKeyFetchPlan([
            'kind' => 'for_records',
            'records' => $recordsList,
        ]);
        if (!is_array($missing) || $missing === []) {
            return;
        }
        $userIds = array_values(array_map('strval', $missing));
        $resolved = ($this->publicKeyResolver)($userIds);
        if ($resolved !== null) {
            $this->addPublicKeys($resolved);
        }
    }

    /**
     * @param list<array<string, mixed>>|null $resolvedKeys
     * @param array<string, list<PublicKeyRecord|array<string, mixed>>|null>|null $resolvedPublicKeys
     * @return array<string, mixed>
     */
    private function buildRecoverSendDoc(
        RecoverSendParams $params,
        ?array $resolvedKeys,
        ?array $resolvedPublicKeys,
    ): array {
        $problem = $params->problem instanceof SendProblem ? $params->problem->value : $params->problem;
        $doc = [
            'conversation_id' => $params->conversationId,
            'problem' => $problem,
        ];
        if ($params->memberIds !== null) {
            $doc['member_ids'] = array_values($params->memberIds);
        }
        $keys = $resolvedKeys ?? ($params->conversationKeys !== null ? $this->normalizeConversationKeyRecords($params->conversationKeys) : null);
        if ($keys !== null) {
            $doc['conversation_keys'] = $keys;
        }
        $pks = $resolvedPublicKeys ?? $params->publicKeys;
        if ($pks !== null) {
            $pk = [];
            foreach ($pks as $uid => $list) {
                if ($list === null) {
                    $pk[(string) $uid] = null;
                } else {
                    $pk[(string) $uid] = array_values(array_map(
                        static fn (PublicKeyRecord|array $r): array => $r instanceof PublicKeyRecord ? $r->toArray() : $r,
                        $list,
                    ));
                }
            }
            $doc['public_keys'] = (object) $pk;
        }
        if ($params->senderId !== null) {
            $doc['sender_id'] = $params->senderId;
        }
        if ($params->signingKeyVersion !== null) {
            $doc['signing_key_version'] = $params->signingKeyVersion;
        }
        return $doc;
    }

    private function resolveConversationKeyFor(string $conversationId, ?string $senderId = null): void
    {
        if ($this->conversationKeyResolver === null || $conversationId === '') {
            return;
        }
        $req = ['kind' => 'for_send', 'conversation_id' => $conversationId];
        if ($senderId !== null && $senderId !== '') {
            $req['sender_id'] = $senderId;
        }
        $restId = $this->conversationKeyFetchPlan($req);
        if (!is_string($restId) || $restId === '') {
            return;
        }
        $this->addConversationKeys(($this->conversationKeyResolver)($restId, []));
    }

    private function resolveConversationKeyForEvent(string $eventB64): void
    {
        if ($this->conversationKeyResolver === null || $eventB64 === '') {
            return;
        }
        $restId = $this->conversationKeyFetchPlan([
            'kind' => 'for_event',
            'event_b64' => $eventB64,
        ]);
        if (!is_string($restId) || $restId === '') {
            return;
        }
        $this->addConversationKeys(($this->conversationKeyResolver)($restId, []));
    }

    /**
     * @return list<string>
     */
    private function missingPublicKeysFor(string $callName, string $paramsJson): array
    {
        $raw = Native::consume(
            Native::ffi()->chat_xdk_missing_public_keys_for(
                $this->requireHandle(),
                Native::cstr($callName),
                Native::cstr($paramsJson),
            )
        );
        return $this->parseUserIds($raw);
    }

    private function resolvePublicKeysForSend(
        ?string $conversationId = null,
        ?string $targetEvent = null,
        ?string $senderId = null,
    ): void {
        if ($this->publicKeyResolver === null) {
            return;
        }
        $doc = [];
        if ($conversationId !== null && $conversationId !== '') {
            $doc['conversation_id'] = $conversationId;
        }
        if ($targetEvent !== null && $targetEvent !== '') {
            $doc['target_event'] = $targetEvent;
        }
        if ($senderId !== null && $senderId !== '') {
            $doc['sender_id'] = $senderId;
        }
        $this->resolvePublicKeysFor('send', Native::jsonEncode((object) $doc));
    }

    private function resolvePublicKeysFor(string $callName, string $paramsJson): void
    {
        if ($this->publicKeyResolver === null) {
            return;
        }
        $missing = $this->missingPublicKeysFor($callName, $paramsJson);
        if ($missing === []) {
            return;
        }
        $resolved = ($this->publicKeyResolver)($missing);
        if ($resolved !== null) {
            $this->addPublicKeys($resolved);
        }
    }

    private function callPrepare(string $paramsJson, string $fnName): PreparedConversationChange
    {
        $resultJson = Native::consume(Native::ffi()->{$fnName}($this->requireHandle(), Native::cstr($paramsJson)));
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return PreparedConversationChange::fromArray($decoded);
    }

    private function callAction(string $paramsJson, string $fnName): PreparedAction
    {
        $resultJson = Native::consume(Native::ffi()->{$fnName}($this->requireHandle(), Native::cstr($paramsJson)));
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return PreparedAction::fromArray($decoded);
    }

    private function callMetadataChange(string $paramsJson, string $fnName): PreparedGroupMetadataChange
    {
        $resultJson = Native::consume(Native::ffi()->{$fnName}($this->requireHandle(), Native::cstr($paramsJson)));
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return PreparedGroupMetadataChange::fromArray($decoded);
    }

    private function callEncrypt(string $paramsJson, string $fnName): SendPayload
    {
        $resultJson = Native::consume(Native::ffi()->{$fnName}($this->requireHandle(), Native::cstr($paramsJson)));
        /** @var array<string, mixed> $decoded */
        $decoded = Native::jsonDecode($resultJson);
        return SendPayload::fromArray($decoded);
    }

    private function callFile(string $paramsJson, string $fnName): string
    {
        $resultB64 = Native::consume(Native::ffi()->{$fnName}($this->requireHandle(), Native::cstr($paramsJson)));
        return Native::b64Decode($resultB64);
    }

    private function buildReactionJson(EncryptReactionParams $params): string
    {
        $doc = ['emoji' => $params->emoji];
        if ($params->targetEvent !== null) {
            $doc['target_event'] = $params->targetEvent;
        }
        if ($params->conversationId !== null) {
            $doc['conversation_id'] = $params->conversationId;
        }
        if ($params->targetMessageSequenceId !== null) {
            $doc['target_message_sequence_id'] = $params->targetMessageSequenceId;
        }
        if ($params->targetAttachmentId !== null) {
            $doc['target_attachment_id'] = $params->targetAttachmentId;
        }
        $this->putIdentityAndKey(
            $doc,
            $params->senderId,
            $params->signingKeyVersion,
            $params->conversationKey,
            $params->conversationKeyVersion,
        );
        return Native::jsonEncode($doc);
    }

    /**
     * @param array<string, string>|null $map
     * @return array<string, string>
     */
    private function encodeConversationKeys(?array $map): array
    {
        $out = [];
        if ($map === null) {
            return $out;
        }
        foreach ($map as $version => $keyBytes) {
            if (!is_string($keyBytes)) {
                throw new \TypeError('conversation key must be a string');
            }
            $out[(string) $version] = Native::b64Encode($keyBytes);
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $doc
     */
    private function putIdentityAndKey(
        array &$doc,
        ?string $senderId,
        ?string $signingKeyVersion,
        ?string $conversationKey,
        ?string $conversationKeyVersion,
    ): void {
        if ($senderId !== null) {
            $doc['sender_id'] = $senderId;
        }
        if ($signingKeyVersion !== null) {
            $doc['signing_key_version'] = $signingKeyVersion;
        }
        $this->putConversationKey($doc, $conversationKey, $conversationKeyVersion);
    }

    /**
     * @param array<string, mixed> $doc
     */
    private function putConversationKey(
        array &$doc,
        ?string $conversationKey,
        ?string $conversationKeyVersion,
    ): void {
        if ($conversationKey !== null) {
            $doc['conversation_key'] = Native::b64Encode($conversationKey);
        }
        if ($conversationKeyVersion !== null) {
            $doc['conversation_key_version'] = $conversationKeyVersion;
        }
    }

    /**
     * @param array<string, mixed> $doc
     * @param list<string>|null $ids
     */
    private function putOptionalIds(array &$doc, string $field, ?array $ids): void
    {
        if ($ids !== null && $ids !== []) {
            $doc[$field] = array_values($ids);
        }
    }

    /**
     * @param list<SigningKeyEntry>|null $keys
     * @return list<array<string, mixed>>
     */
    private function serializeSigningKeys(?array $keys): array
    {
        if ($keys === null) {
            return [];
        }
        $out = [];
        foreach ($keys as $entry) {
            if (!$entry instanceof SigningKeyEntry) {
                throw new \TypeError('Expected SigningKeyEntry');
            }
            $out[] = $entry->toArray();
        }
        return $out;
    }

    /**
     * @param list<PublicKeyInput>|null $keys
     * @return list<array<string, mixed>>
     */
    private function serializePublicKeys(?array $keys): array
    {
        if ($keys === null) {
            return [];
        }
        $out = [];
        foreach ($keys as $entry) {
            if (!$entry instanceof PublicKeyInput) {
                throw new \TypeError('Expected PublicKeyInput');
            }
            $out[] = $entry->toArray();
        }
        return $out;
    }

    /**
     * @param list<EntityDescriptor> $entities
     * @return list<array{0: int, 1: int, 2: string}>
     */
    private function serializeEntities(array $entities): array
    {
        $out = [];
        foreach ($entities as $e) {
            if (!$e instanceof EntityDescriptor) {
                throw new \TypeError('Expected EntityDescriptor');
            }
            $out[] = $e->toTuple();
        }
        return $out;
    }

    /**
     * @param list<AttachmentDescriptor> $attachments
     * @return list<array<string, mixed>>
     */
    private function serializeAttachments(array $attachments): array
    {
        $out = [];
        foreach ($attachments as $a) {
            if (!$a instanceof AttachmentDescriptor) {
                throw new \TypeError('Expected AttachmentDescriptor');
            }
            $out[] = $a->toArray();
        }
        return $out;
    }

    /**
     * @param list<CallToAction> $ctas
     * @return list<object>
     */
    private function serializeCtas(array $ctas): array
    {
        $out = [];
        foreach ($ctas as $cta) {
            if (!$cta instanceof CallToAction) {
                throw new \TypeError('Expected CallToAction');
            }
            $out[] = (object) $cta->toArray();
        }
        return $out;
    }

    /**
     * @return list<string>
     */
    private function parseUserIds(string $json): array
    {
        if ($json === '') {
            return [];
        }
        $parsed = Native::jsonDecode($json);
        return is_array($parsed) ? array_values(array_map('strval', $parsed)) : [];
    }
}
