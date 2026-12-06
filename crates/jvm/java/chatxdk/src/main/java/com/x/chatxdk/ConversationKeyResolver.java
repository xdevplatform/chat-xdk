package com.x.chatxdk;

import com.x.chatxdk.Types.ConversationKeyRecord;

import java.util.List;

/**
 * Fetches conversation keys for a {@link Chat}: set one with
 * {@link Chat#setResolveConversationKeys}.
 *
 * <p>{@code conversationId} is the REST conversation id ({@code A-B} for 1:1, {@code g...} for
 * groups), ready to interpolate directly into {@code GET /2/chat/conversations/:id/keys}. Signing
 * and the key cache stay on the canonical colon form ({@code A:B}). When {@code keyVersions} is
 * empty, fetch the latest key; otherwise fetch those versions.
 */
@FunctionalInterface
public interface ConversationKeyResolver {

    /**
     * Fetch conversation keys for {@code conversationId}.
     *
     * @param conversationId REST conversation id ({@code A-B} for 1:1, {@code g...} for groups).
     * @param keyVersions specific key versions to fetch, or empty for the latest key.
     * @return conversation key records, or empty/null when none are returned.
     * @throws Exception to fail the call that ran the resolver.
     */
    List<ConversationKeyRecord> resolve(String conversationId, List<String> keyVersions)
            throws Exception;
}
