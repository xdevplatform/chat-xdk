package com.x.chatxdk;

import com.x.chatxdk.Types.ConversationKeyRecord;

import java.util.List;

/**
 * Fetches conversation keys from {@code GET /2/chat/conversations/:id/keys} for a {@link Chat}:
 * set one with {@link Chat#setResolveConversationKeys}.
 *
 * <p>{@code conversationId} is normalized to the X API REST form ({@code A-B} for 1:1, {@code g...}
 * for groups). When {@code keyVersions} is empty, omit the {@code key_versions} query parameter to
 * fetch the latest key; otherwise pass them as a comma-separated {@code key_versions} query
 * parameter (at most 20 versions per call).
 */
@FunctionalInterface
public interface ConversationKeyResolver {

    /**
     * Fetch conversation keys for {@code conversationId}.
     *
     * @param conversationId REST-format conversation id.
     * @param keyVersions specific key versions to fetch (up to 20), or empty for the latest key.
     * @return the records from the response's {@code data} array, or empty/null when none are
     *     returned (e.g. a 200-with-errors response omitting {@code data}).
     * @throws Exception to fail the call that ran the resolver.
     */
    List<ConversationKeyRecord> resolve(String conversationId, List<String> keyVersions)
            throws Exception;
}
