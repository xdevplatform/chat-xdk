package com.x.chatxdk;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.jna.Memory;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * Reads a chat's feature switches ({@code GET /2/chat/features}) when the chat is created, when
 * its identity is set, and again after each answer. The native core decides what to fetch, when to
 * fetch it again and what an answer means; this class performs each GET it hands out with
 * {@link FeatureHttp} and reports the status and body to it. Nothing here is API.
 */
final class FeatureFetch {
    private static final byte[] EMPTY = new byte[0];

    private static final ScheduledExecutorService SCHEDULER =
            Executors.newSingleThreadScheduledExecutor(daemonFactory("chatxdk-features-sched"));

    private static final ExecutorService WORKER =
            Executors.newCachedThreadPool(daemonFactory("chatxdk-features-io"));

    private FeatureFetch() {}

    private static ThreadFactory daemonFactory(String name) {
        return r -> {
            Thread t = new Thread(r, name);
            t.setDaemon(true);
            return t;
        };
    }

    /**
     * Start {@code chat}'s reads of the feature switches for its identity: perform the GET the
     * core hands out, if any, and then each GET the core hands back.
     */
    static void start(Chat chat) {
        schedule(chat.startFeatures());
    }

    /** Perform the GET {@code json} describes, if any, after its delay. */
    private static void schedule(String json) {
        if (json.isEmpty()) {
            return;
        }
        JsonNode fetch;
        try {
            fetch = ChatJson.MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
        long id = fetch.get("id").asLong();
        String url = fetch.get("url").asText();
        long timeoutMs = fetch.get("timeout_ms").asLong();
        int maxBytes = fetch.get("max_bytes").asInt();
        long delayMs = fetch.path("delay_ms").asLong();
        if (delayMs <= 0) {
            WORKER.execute(() -> perform(id, url, timeoutMs, maxBytes));
            return;
        }
        SCHEDULER.schedule(
                () -> WORKER.execute(() -> perform(id, url, timeoutMs, maxBytes)),
                delayMs,
                TimeUnit.MILLISECONDS);
    }

    /**
     * For this repository's tests: the endpoint of every chat that does not set its own, or the X
     * API's when {@code endpoint} is null.
     */
    static void setDefaultEndpoint(String endpoint) {
        if (endpoint == null) {
            FfiStrings.consume(FeatureNative.INSTANCE.chat_xdk_internal_feature_set_default_endpoint(null));
            return;
        }
        try (Memory e = FfiStrings.utf8(endpoint)) {
            FfiStrings.consume(FeatureNative.INSTANCE.chat_xdk_internal_feature_set_default_endpoint(e));
        }
    }

    /**
     * Perform the GET; when it ends, or at its timeout, its status and body go back to the core,
     * and the refresh or retry the core returns, if any, is scheduled. Status 0 when no complete
     * response arrived.
     */
    private static void perform(long id, String url, long timeoutMs, int maxBytes) {
        int status = 0;
        byte[] body = EMPTY;
        int timeout = (int) Math.min(Integer.MAX_VALUE, Math.max(1L, timeoutMs));
        try {
            FeatureHttp.Answer answer = FeatureHttp.get(url, timeout, maxBytes, SCHEDULER);
            status = answer.status;
            body = answer.body;
        } catch (Throwable ignored) {
            // No complete response: status 0.
        }
        complete(id, status, body);
    }

    private static void complete(long id, int status, byte[] body) {
        schedule(FfiStrings.consume(
                FeatureNative.INSTANCE.chat_xdk_internal_feature_complete(id, status, body, body.length)));
    }
}
