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
                    throw new ChatXdkException(
                        ChatXdkErrorKind.InvalidState,
                        "cannot recover from recipient_key_changed without PublicKeys or a ResolvePublicKeys hook");
                }
                var pending = pkResolve(needPk);
                resolvedPublicKeys = (pending == null ? null : await pending.ConfigureAwait(false))
                    ?? new Dictionary<string, IReadOnlyList<PublicKeyRecord>>();
            }

            var payload = BuildRecoverSendPayload(parameters, resolvedKeys, resolvedPublicKeys);
            return RecoverSendFromJson(JsonSerializer.Serialize(payload, JsonOpts));
        }

        private async Task ResolveConversationKeyForAsync(string? conversationId)
        {
            var resolve = _resolveConversationKeys;
            if (resolve == null || string.IsNullOrEmpty(conversationId))
                return;
            var canonicalId = NeedsConversationKey(conversationId!);
            if (canonicalId == null)
                return;
            var pending = resolve(canonicalId, Array.Empty<string>());
            var fetched = pending == null ? null : await pending.ConfigureAwait(false);
            if (fetched == null || fetched.Count == 0)
                return;
            await ResolveSignerPublicKeysForRecordsAsync(fetched).ConfigureAwait(false);
            AddConversationKeys(fetched);
        }

        /// <summary>
        /// <see cref="EncryptMessage"/>, fetching the latest conversation key through
        /// <see cref="ResolveConversationKeys"/> when the key cache is cold for the conversation.
        /// </summary>
        public async Task<SendPayload> EncryptMessageAsync(EncryptMessageParams parameters)
        {
            Compat.ThrowIfNull(parameters);
            if (parameters.ConversationKey == null && string.IsNullOrEmpty(parameters.ConversationKeyVersion))
                await ResolveConversationKeyForAsync(parameters.ConversationId).ConfigureAwait(false);
            return EncryptMessage(parameters);
        }
    }
}
