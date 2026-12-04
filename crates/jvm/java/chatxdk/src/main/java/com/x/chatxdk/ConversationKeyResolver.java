package com.x.chatxdk;

import com.x.chatxdk.Types.ConversationKeyRecord;

import java.util.List;

/**
 * Fetches conversation keys for a {@link Chat}: set one with
 * {@link Chat#setResolveConversationKeys}.
 *
 * <p>{@code conversationId} is the canonical conversation id ({@code A:B} for 1:1, {@code g...}
 * for groups); callers whose HTTP path uses hyphens rehyphenate {@code :} to {@code -} in their
 * HTTP layer. When {@code keyVersions} is empty, fetch the latest key; otherwise fetch those
 * versions.
 */
@FunctionalInterface
public interface ConversationKeyResolver {

    /**
     * Fetch conversation keys for {@code conversationId}.
     *
     * @param conversationId canonical conversation id ({@code A:B} or {@code g...}).
     * @param keyVersions specific key versions to fetch, or empty for the latest key.
     * @return conversation key records, or empty/null when none are returned.
     * @throws Exception to fail the call that ran the resolver.
     */
    List<ConversationKeyRecord> resolve(String conversationId, List<String> keyVersions)
            throws Exception;
}
