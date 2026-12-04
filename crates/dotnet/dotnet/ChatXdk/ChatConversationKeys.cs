using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace ChatXdk
{
    public sealed partial class Chat
    {
        /// <summary>
        /// <see cref="AddConversationKeys"/>, resolving any missing signer public keys through
        /// <see cref="ResolvePublicKeys"/> when set.
        /// </summary>
        public async Task<AddConversationKeysResult> AddConversationKeysAsync(
            IReadOnlyList<ConversationKeyRecord>? records)
        {
            var result = AddConversationKeys(records);
            var pkResolve = _resolvePublicKeys;
            if (pkResolve != null && result.MissingSigningKeys.Count > 0)
            {
                var missing = MissingPublicKeysFromMap(result.MissingSigningKeys);
                if (missing.Count > 0)
                {
                    await ResolveAsync(pkResolve, missing).ConfigureAwait(false);
                    result = AddConversationKeys(records);
                }
            }
            return result;
        }

        /// <summary>
        /// Force-fetch conversation keys through <see cref="ResolveConversationKeys"/> (bypassing
        /// cooldown and chunking <paramref name="keyVersions"/> in batches of 20), verify them,
        /// and update the key cache.
        /// </summary>
        public async Task<AddConversationKeysResult> RefreshConversationKeysAsync(
            string conversationId,
            IReadOnlyList<string>? keyVersions = null)
        {
            Compat.ThrowIfNull(conversationId);
            var resolve = _resolveConversationKeys;
            if (resolve == null)
            {
                throw new ChatXdkException(
                    ChatXdkErrorKind.InvalidState,
                    "cannot refresh conversation keys without a ResolveConversationKeys hook; pass keys directly or set ResolveConversationKeys");
            }
            var (restId, batches) = PrepareConversationKeysRefresh(conversationId, keyVersions);
            var allRecords = new List<ConversationKeyRecord>();
            foreach (var batch in batches)
            {
                var pending = resolve(restId, batch);
                var fetched = pending == null ? null : await pending.ConfigureAwait(false);
                if (fetched != null)
                {
                    foreach (var rec in fetched)
                    {
                        if (rec != null)
                            allRecords.Add(rec);
                    }
                }
            }
            return await AddConversationKeysAsync(allRecords).ConfigureAwait(false);
        }

        /// <summary>
        /// Force-fetch public keys through <see cref="ResolvePublicKeys"/>, bypassing cooldown.
        /// </summary>
        public async Task RefreshPublicKeysAsync(IReadOnlyList<string> userIds)
        {
            Compat.ThrowIfNull(userIds);
            if (userIds.Count == 0)
                return;
            var resolve = _resolvePublicKeys;
            if (resolve == null)
            {
                throw new ChatXdkException(
                    ChatXdkErrorKind.InvalidState,
                    "cannot refresh public keys without a ResolvePublicKeys hook; call AddPublicKeys or set ResolvePublicKeys");
            }
            ClearPublicKeyLookups(userIds);
            await ResolveAsync(resolve, userIds).ConfigureAwait(false);
        }

        /// <summary>
        /// Recover from a <c>POST /2/chat/conversations/:id/messages</c> send problem
        /// (<c>conversation-key-out-of-date</c> or <c>recipient-key-changed</c>), invoking
        /// <see cref="ResolveConversationKeys"/> and/or <see cref="ResolvePublicKeys"/> when needed.
        /// </summary>
        public async Task<SendRecovery> RecoverSendAsync(RecoverSendParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            var initialJson = BuildRecoverSendJson(parameters);
            var (needCk, needPk) = PrepareSendRecovery(initialJson);
            IReadOnlyList<ConversationKeyRecord>? resolvedKeys = null;
            if (needCk != null)
            {
                var ckResolve = _resolveConversationKeys;
                if (ckResolve == null)
                {
                    throw new ChatXdkException(
                        ChatXdkErrorKind.InvalidState,
                        "cannot recover from conversation-key-out-of-date without ConversationKeys or a ResolveConversationKeys hook");
                }
                var pending = ckResolve(needCk, Array.Empty<string>());
                resolvedKeys = (pending == null ? null : await pending.ConfigureAwait(false))
                    ?? Array.Empty<ConversationKeyRecord>();
            }
            var publicKeysRefreshed = false;
            if (needPk.Count > 0)
            {
                if (_resolvePublicKeys == null)
                {
                    throw new ChatXdkException(
                        ChatXdkErrorKind.InvalidState,
                        "cannot recover from recipient-key-changed without PublicKeys or a ResolvePublicKeys hook");
                }
                await RefreshPublicKeysAsync(needPk).ConfigureAwait(false);
                publicKeysRefreshed = true;
            }
            var effectiveKeys = resolvedKeys ?? parameters.ConversationKeys;
            if (effectiveKeys != null && effectiveKeys.Count > 0 && _resolvePublicKeys != null)
                await AddConversationKeysAsync(effectiveKeys).ConfigureAwait(false);
            return RecoverSendFromJson(BuildRecoverSendJson(parameters, resolvedKeys, publicKeysRefreshed));
        }

        private async Task ResolveConversationKeyForAsync(string? conversationId)
        {
            var resolve = _resolveConversationKeys;
            if (resolve == null || string.IsNullOrEmpty(conversationId))
                return;
            var restId = NeedsConversationKey(conversationId!);
            if (restId == null)
                return;
            var pending = resolve(restId, Array.Empty<string>());
            var fetched = pending == null ? null : await pending.ConfigureAwait(false);
            await AddConversationKeysAsync(fetched).ConfigureAwait(false);
        }

        private async Task ResolveConversationKeyForEventAsync(string? eventB64)
        {
            var resolve = _resolveConversationKeys;
            if (resolve == null || string.IsNullOrEmpty(eventB64))
                return;
            var need = NeedsConversationKeyForEvent(eventB64!);
            if (need == null)
                return;
            var pending = resolve(need.ConversationId, new[] { need.ConversationKeyVersion });
            var fetched = pending == null ? null : await pending.ConfigureAwait(false);
            await AddConversationKeysAsync(fetched).ConfigureAwait(false);
        }

        public async Task<SendPayload> EncryptMessageAsync(EncryptMessageParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return EncryptMessage(parameters);
        }

        public async Task<SendPayload> EncryptForwardAsync(EncryptForwardParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return EncryptForward(parameters);
        }

        public async Task<SendPayload> EncryptReplyAsync(EncryptReplyParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return EncryptReply(parameters);
        }

        public async Task<SendPayload> EncryptAddReactionAsync(EncryptReactionParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
            {
                if (!string.IsNullOrEmpty(parameters.ConversationId))
                    await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
                else if (!string.IsNullOrEmpty(parameters.TargetEvent))
                    await ResolveConversationKeyForEventAsync(parameters.TargetEvent).ConfigureAwait(false);
            }
            return EncryptAddReaction(parameters);
        }

        public async Task<SendPayload> EncryptRemoveReactionAsync(EncryptReactionParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
            {
                if (!string.IsNullOrEmpty(parameters.ConversationId))
                    await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
                else if (!string.IsNullOrEmpty(parameters.TargetEvent))
                    await ResolveConversationKeyForEventAsync(parameters.TargetEvent).ConfigureAwait(false);
            }
            return EncryptRemoveReaction(parameters);
        }

        public async Task<SendPayload> EncryptEditAsync(EncryptEditParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
            {
                if (!string.IsNullOrEmpty(parameters.ConversationId))
                    await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
                else if (!string.IsNullOrEmpty(parameters.TargetEvent))
                    await ResolveConversationKeyForEventAsync(parameters.TargetEvent).ConfigureAwait(false);
            }
            return EncryptEdit(parameters);
        }

        public async Task<byte[]> EncryptFileAsync(EncryptFileParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForEventAsync(parameters.EventB64).ConfigureAwait(false);
            return EncryptFile(parameters);
        }

        public async Task<FileEncryptor> FileEncryptorAsync(FileEncryptorParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForEventAsync(parameters.EventB64).ConfigureAwait(false);
            return FileEncryptor(parameters);
        }

        public async Task<PreparedGroupMetadataChange> PrepareGroupTitleChangeAsync(
            GroupTitleChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return PrepareGroupTitleChange(parameters);
        }

        public async Task<PreparedGroupMetadataChange> PrepareGroupDescriptionChangeAsync(
            GroupDescriptionChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return PrepareGroupDescriptionChange(parameters);
        }

        public async Task<PreparedAction> PrepareGroupAvatarChangeAsync(GroupAvatarChangeParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return PrepareGroupAvatarChange(parameters);
        }
    }
}
