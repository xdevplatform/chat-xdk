using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading.Tasks;

namespace ChatXdk
{
    public sealed partial class Chat
    {
        private async Task ResolveSignerPublicKeysForRecordsAsync(
            IReadOnlyList<ConversationKeyRecord>? records)
        {
            var pkResolve = _resolvePublicKeys;
            if (pkResolve == null || records == null || records.Count == 0)
                return;
            var missing = MissingPublicKeysForRecords(records);
            if (missing.Count > 0)
                await ResolveAsync(pkResolve, missing).ConfigureAwait(false);
        }

        /// <summary>
        /// Recover from a send problem (<see cref="SendProblem.ConversationKeyOutOfDate"/> or
        /// <see cref="SendProblem.RecipientKeyChanged"/>), invoking
        /// <see cref="ResolveConversationKeys"/> and/or <see cref="ResolvePublicKeys"/> when needed.
        /// </summary>
        public async Task<SendRecovery> RecoverSendAsync(RecoverSendParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            var (problem, needCk, needPk) = FetchPlanForRecovery(parameters);
            IReadOnlyList<ConversationKeyRecord>? resolvedKeys = null;
            if (needCk != null)
            {
                var ckResolve = _resolveConversationKeys;
                if (ckResolve == null)
                {
                    throw new ChatXdkException(
                        ChatXdkErrorKind.InvalidState,
                        "cannot recover from conversation_key_out_of_date without ConversationKeys or a ResolveConversationKeys hook");
                }
                var pending = ckResolve(needCk, Array.Empty<string>());
                resolvedKeys = (pending == null ? null : await pending.ConfigureAwait(false))
                    ?? Array.Empty<ConversationKeyRecord>();
            }
            var effectiveKeys = resolvedKeys ?? parameters.ConversationKeys;
            if (problem == "conversation_key_out_of_date" && effectiveKeys != null && effectiveKeys.Count > 0)
                await ResolveSignerPublicKeysForRecordsAsync(effectiveKeys).ConfigureAwait(false);

            IReadOnlyDictionary<string, IReadOnlyList<PublicKeyRecord>>? resolvedPublicKeys = null;
            if (needPk.Count > 0)
            {
                var pkResolve = _resolvePublicKeys;
                if (pkResolve == null)
                {
                    if (parameters.PublicKeys == null)
                    {
                        throw new ChatXdkException(
                            ChatXdkErrorKind.InvalidState,
                            "cannot recover from recipient_key_changed without PublicKeys or a ResolvePublicKeys hook");
                    }
                }
                else
                {
                    var pending = pkResolve(needPk);
                    var fetched = (pending == null ? null : await pending.ConfigureAwait(false))
                        ?? new Dictionary<string, IReadOnlyList<PublicKeyRecord>>();
                    if (parameters.PublicKeys != null)
                    {
                        var merged = new Dictionary<string, IReadOnlyList<PublicKeyRecord>>();
                        foreach (var kv in fetched)
                            merged[kv.Key] = kv.Value;
                        foreach (var kv in parameters.PublicKeys)
                            merged[kv.Key] = kv.Value;
                        resolvedPublicKeys = merged;
                    }
                    else
                    {
                        resolvedPublicKeys = fetched;
                    }
                }
            }

            var payload = BuildRecoverSendPayload(parameters, resolvedKeys, resolvedPublicKeys);
            return RecoverSendFromJson(JsonSerializer.Serialize(payload, JsonOpts));
        }

        private async Task ResolveConversationKeyForAsync(string? conversationId, string? senderId = null)
        {
            var resolve = _resolveConversationKeys;
            if (resolve == null || string.IsNullOrEmpty(conversationId))
                return;
            var restId = NeedsConversationKey(conversationId!, senderId);
            if (restId == null)
                return;
            var pending = resolve(restId, Array.Empty<string>());
            var fetched = pending == null ? null : await pending.ConfigureAwait(false);
            if (fetched == null || fetched.Count == 0)
                return;
            await ResolveSignerPublicKeysForRecordsAsync(fetched).ConfigureAwait(false);
            AddConversationKeys(fetched);
        }

        private async Task ResolveConversationKeyForEventAsync(string? eventB64)
        {
            var resolve = _resolveConversationKeys;
            if (resolve == null || string.IsNullOrEmpty(eventB64))
                return;
            var restId = NeedsConversationKeyForEvent(eventB64!);
            if (restId == null)
                return;
            var pending = resolve(restId, Array.Empty<string>());
            var fetched = pending == null ? null : await pending.ConfigureAwait(false);
            if (fetched == null || fetched.Count == 0)
                return;
            await ResolveSignerPublicKeysForRecordsAsync(fetched).ConfigureAwait(false);
            AddConversationKeys(fetched);
        }

        private async Task ResolvePublicKeysForSendAsync(
            string? conversationId,
            string? targetEvent,
            string? senderId)
        {
            var resolve = _resolvePublicKeys;
            if (resolve == null)
                return;
            var lookupJson = ParamsJson(new Dictionary<string, object?>
            {
                ["conversation_id"] = conversationId,
                ["target_event"] = targetEvent,
                ["sender_id"] = senderId,
            });
            var missing = MissingPublicKeysFor("send", lookupJson);
            if (missing.Count > 0)
                await ResolveAsync(resolve, missing).ConfigureAwait(false);
        }

        /// <summary>
        /// <see cref="EncryptMessage"/>, fetching missing participant public keys (in connected-app
        /// mode) and conversation keys through the hooks.
        /// </summary>
        public async Task<SendPayload> EncryptMessageAsync(EncryptMessageParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
            return EncryptMessage(parameters);
        }

        /// <summary>
        /// <see cref="EncryptForward"/>, fetching missing participant public keys (in connected-app
        /// mode) and conversation keys through the hooks.
        /// </summary>
        public async Task<SendPayload> EncryptForwardAsync(EncryptForwardParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
            return EncryptForward(parameters);
        }

        /// <summary>
        /// <see cref="EncryptReply"/>, fetching missing participant public keys (in connected-app
        /// mode) and conversation keys through the hooks.
        /// </summary>
        public async Task<SendPayload> EncryptReplyAsync(EncryptReplyParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
            return EncryptReply(parameters);
        }

        /// <summary>
        /// <see cref="EncryptAddReaction"/>, fetching missing participant public keys (in
        /// connected-app mode) and conversation keys through the hooks.
        /// </summary>
        public async Task<SendPayload> EncryptAddReactionAsync(EncryptReactionParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, parameters.TargetEvent, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
            {
                if (!string.IsNullOrEmpty(parameters.ConversationId))
                    await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
                else if (!string.IsNullOrEmpty(parameters.TargetEvent))
                    await ResolveConversationKeyForEventAsync(parameters.TargetEvent).ConfigureAwait(false);
            }
            return EncryptAddReaction(parameters);
        }

        /// <summary>
        /// <see cref="EncryptRemoveReaction"/>, fetching missing participant public keys (in
        /// connected-app mode) and conversation keys through the hooks.
        /// </summary>
        public async Task<SendPayload> EncryptRemoveReactionAsync(EncryptReactionParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, parameters.TargetEvent, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
            {
                if (!string.IsNullOrEmpty(parameters.ConversationId))
                    await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
                else if (!string.IsNullOrEmpty(parameters.TargetEvent))
                    await ResolveConversationKeyForEventAsync(parameters.TargetEvent).ConfigureAwait(false);
            }
            return EncryptRemoveReaction(parameters);
        }

        /// <summary>
        /// <see cref="EncryptEdit"/>, fetching missing participant public keys (in connected-app
        /// mode) and conversation keys through the hooks.
        /// </summary>
        public async Task<SendPayload> EncryptEditAsync(EncryptEditParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, parameters.TargetEvent, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
            {
                if (!string.IsNullOrEmpty(parameters.ConversationId))
                    await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
                else if (!string.IsNullOrEmpty(parameters.TargetEvent))
                    await ResolveConversationKeyForEventAsync(parameters.TargetEvent).ConfigureAwait(false);
            }
            return EncryptEdit(parameters);
        }

        /// <summary>
        /// <see cref="PrepareMessageDelete"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareMessageDeleteAsync(MessageDeleteParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareMessageDelete(parameters);
        }

        /// <summary>
        /// <see cref="PrepareMarkConversationRead"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareMarkConversationReadAsync(MarkConversationReadParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareMarkConversationRead(parameters);
        }

        /// <summary>
        /// <see cref="PrepareMessageTtlChange"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareMessageTtlChangeAsync(MessageTtlChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareMessageTtlChange(parameters);
        }

        /// <summary>
        /// <see cref="PrepareMessageTtlRemove"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareMessageTtlRemoveAsync(MessageTtlRemoveParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareMessageTtlRemove(parameters);
        }

        /// <summary>
        /// <see cref="PrepareConversationMute"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareConversationMuteAsync(ConversationMuteParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareConversationMute(parameters);
        }

        /// <summary>
        /// <see cref="PrepareScreenCapture"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareScreenCaptureAsync(ScreenCaptureParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareScreenCapture(parameters);
        }

        /// <summary>
        /// <see cref="PrepareConversationArchive"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareConversationArchiveAsync(ConversationArchiveParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareConversationArchive(parameters);
        }

        /// <summary>
        /// <see cref="PrepareConversationDelete"/>, fetching missing participant public keys
        /// through <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareConversationDeleteAsync(ConversationDeleteParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareConversationDelete(parameters);
        }

        /// <summary>
        /// <see cref="EncryptFile"/>, fetching the message's conversation key through
        /// <see cref="ResolveConversationKeys"/> when the key cache is cold for the conversation.
        /// </summary>
        public async Task<byte[]> EncryptFileAsync(EncryptFileParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForEventAsync(parameters.EventB64).ConfigureAwait(false);
            return EncryptFile(parameters);
        }

        /// <summary>
        /// <see cref="FileEncryptor"/>, fetching the message's conversation key through
        /// <see cref="ResolveConversationKeys"/> when the key cache is cold for the conversation.
        /// </summary>
        public async Task<FileEncryptor> FileEncryptorAsync(FileEncryptorParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForEventAsync(parameters.EventB64).ConfigureAwait(false);
            return FileEncryptor(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupLeave"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupLeaveAsync(GroupLeaveParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupLeave(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupTitleChange"/>, fetching the group's latest conversation key
        /// and missing sender public keys through the configured hooks.
        /// </summary>
        public async Task<PreparedGroupMetadataChange> PrepareGroupTitleChangeAsync(
            GroupTitleChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupTitleChange(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupDescriptionChange"/>, fetching the group's latest conversation key
        /// and missing sender public keys through the configured hooks.
        /// </summary>
        public async Task<PreparedGroupMetadataChange> PrepareGroupDescriptionChangeAsync(
            GroupDescriptionChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupDescriptionChange(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupAvatarChange"/>, fetching the group's latest conversation key
        /// and missing sender public keys through the configured hooks.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupAvatarChangeAsync(GroupAvatarChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            if (string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupAvatarChange(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupAdminsAdd"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupAdminsAddAsync(GroupAdminsAddParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupAdminsAdd(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupAdminsRemove"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupAdminsRemoveAsync(GroupAdminsRemoveParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupAdminsRemove(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupInviteEnable"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupInviteEnableAsync(GroupInviteEnableParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupInviteEnable(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupInviteDisable"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupInviteDisableAsync(GroupInviteDisableParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupInviteDisable(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupJoinRequest"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupJoinRequestAsync(GroupJoinRequestParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupJoinRequest(parameters);
        }

        /// <summary>
        /// <see cref="PrepareGroupJoinReject"/>, fetching missing sender public keys through
        /// <see cref="ResolvePublicKeys"/> when in connected-app mode.
        /// </summary>
        public async Task<PreparedAction> PrepareGroupJoinRejectAsync(GroupJoinRejectParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            await ResolvePublicKeysForSendAsync(parameters.ConversationId, null, parameters.SenderId).ConfigureAwait(false);
            return PrepareGroupJoinReject(parameters);
        }
    }
}
