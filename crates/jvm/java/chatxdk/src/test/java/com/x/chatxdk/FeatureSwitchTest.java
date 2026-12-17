package com.x.chatxdk;

import static com.x.chatxdk.TestCompat.*;
import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.Headers;
import com.x.chatxdk.Types.*;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.HttpCookie;
import java.net.PasswordAuthentication;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Feature switches (GET /2/chat/features). Nothing is called: each chat reads from a local server
 * through the package-private constructor, and sends show the format: signature version "7" is
 * v0, "10" is v1.
 */
class FeatureSwitchTest {

    @BeforeAll
    static void keepFeatureReadsOffline() {
        FeatureServer.keepOffline();
    }

    /** How long after an answer a chat reads its switches again. */
    private static final Duration DEFAULT_REFRESH = Duration.ofMinutes(5);

    /**
     * A keyed chat that reads its feature switches from {@code endpoint} within {@code timeoutMs},
     * again {@code refresh} after each answer. It has no session identity, so it reads no bucket.
     */
    private static Chat newChat(String endpoint, long timeoutMs, Duration refresh) throws Exception {
        Chat chat = new Chat(null, endpoint, Duration.ofMillis(timeoutMs), refresh);
        chat.generateKeypairs();
        return chat;
    }

    private static Chat newChat(String endpoint, long timeoutMs) throws Exception {
        return newChat(endpoint, timeoutMs, DEFAULT_REFRESH);
    }

    private static Chat newChat(String endpoint) throws Exception {
        return newChat(endpoint, 2000);
    }

    /** The signature version of a send: "7" for v0, "10" for v1. */
    private static String sendVersion(Chat chat) {
        EncryptMessageParams p = new EncryptMessageParams("conv-1", "hello");
        p.senderId = "1001";
        p.signingKeyVersion = "1";
        p.conversationKey = new byte[32];
        p.conversationKeyVersion = "1";
        try {
            return chat.encryptMessage(p).signatureInfo.signatureVersion;
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static void waitFor(String what, BooleanSupplier condition) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(20);
        }
        assertTrue(condition.getAsBoolean(), "timed out waiting for " + what);
    }

    @Test
    void featureSwitchesAreNotPublicApi() {
        for (Method method : Chat.class.getMethods()) {
            assertFalse(method.getName().toLowerCase().contains("feature"), method.getName());
        }
        // The public constructors take no feature endpoint: Chat() and Chat(juiceboxConfigJson).
        assertEquals(
                listOf("", "String"),
                Arrays.stream(Chat.class.getConstructors())
                        .map(c -> Arrays.stream(c.getParameterTypes())
                                .map(Class::getSimpleName)
                                .collect(Collectors.joining(",")))
                        .sorted()
                        .collect(Collectors.toList()));
        for (Class<?> type : Types.class.getClasses()) {
            assertFalse(type.getSimpleName().contains("Feature"), type.getSimpleName());
        }
        assertTrue(Arrays.stream(ChatNative.class.getMethods())
                .noneMatch(method -> method.getName().contains("feature")));
        assertFalse(Modifier.isPublic(FeatureNative.class.getModifiers()));
        assertFalse(Modifier.isPublic(FeatureFetch.class.getModifiers()));
    }

    @Test
    void aChatReadsItsSendersBucketOnceItsIdentityIsSet() throws Exception {
        try (FeatureServer server = new FeatureServer(); Chat chat = newChat(server.endpoint)) {
            waitFor("the request", () -> server.queries().size() == 1);
            assertEquals("", server.queries().get(0), "no identity: no bucket");
            waitFor("v0", () -> sendVersion(chat).equals("7"));
            chat.setIdentity(new SetIdentityParams("1234561001", "1"));
            waitFor("the bucket's request", () -> server.queries().size() == 2);
            assertEquals("bucket=1001", server.queries().get(1), "the user id's last four digits");
            waitFor("v0 for the bucket", () -> sendVersion(chat).equals("7"));
            chat.setIdentity(new SetIdentityParams("9991001", "1"));
            for (int i = 0; i < 5; i++) {
                sendVersion(chat);
            }
            Thread.sleep(300);
            assertEquals(2, server.queries().size(), "the same bucket reads nothing new: " + server.queries());
        }
    }

    @Test
    void chatsOfOneSenderShareTheirBucketsRead() throws Exception {
        try (FeatureServer server = new FeatureServer();
                Chat first = newChat(server.endpoint);
                Chat second = newChat(server.endpoint);
                Chat other = newChat(server.endpoint)) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 500);
            first.setIdentity(new SetIdentityParams("1001", "1"));
            second.setIdentity(new SetIdentityParams("51001", "1"));
            other.setIdentity(new SetIdentityParams("2002", "1"));
            waitFor("v0 everywhere", () -> listOf(first, second, other).stream()
                    .allMatch(chat -> sendVersion(chat).equals("7")));
            List<String> bucketed = server.queries().stream()
                    .filter(query -> !query.isEmpty())
                    .sorted()
                    .collect(Collectors.toList());
            assertEquals(listOf("bucket=1001", "bucket=2002"), bucketed, server.queries().toString());
        }
    }

    @Test
    void aRefreshReachesARunningChat() throws Exception {
        try (FeatureServer server = new FeatureServer();
                Chat chat = newChat(server.endpoint, 2000, Duration.ofMillis(300))) {
            waitFor("v0", () -> sendVersion(chat).equals("7"));
            server.set(200, "{\"features\":{}}", 0);
            waitFor("v1 after the refresh", () -> sendVersion(chat).equals("10"));
            server.set(200, "{\"features\":{\"v1_send\":false}}", 0);
            waitFor("v0 again", () -> sendVersion(chat).equals("7"));
        }
    }

    @Test
    void thePublicConstructorReadsTheDefaultEndpoint() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            FeatureFetch.setDefaultEndpoint(server.endpoint);
            try (Chat chat = new Chat()) {
                waitFor("the request", () -> server.queries().size() == 1);
                chat.generateKeypairs();
                waitFor("v0", () -> sendVersion(chat).equals("7"));
            } finally {
                FeatureServer.keepOffline();
            }
        }
    }

    @Test
    void aSendNeverWaitsForTheRequest() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 2000);
            try (Chat chat = newChat(server.endpoint, 3000)) {
                long started = System.nanoTime();
                assertEquals("10", sendVersion(chat));
                assertTrue(System.nanoTime() - started < Duration.ofSeconds(1).toNanos());
            }
        }
    }

    @Test
    void chatsCreatedWhileARequestIsInFlightShareIt() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 800);
            List<Chat> chats = new ArrayList<>();
            try {
                for (int i = 0; i < 4; i++) {
                    chats.add(newChat(server.endpoint));
                }
                waitFor("v0 everywhere", () -> chats.stream().allMatch(chat -> sendVersion(chat).equals("7")));
                assertEquals(1, server.queries().size(), server.queries().toString());

                try (Chat later = newChat(server.endpoint)) {
                    assertEquals("7", sendVersion(later), "the later chat takes the latest answer at once");
                    Thread.sleep(200);
                    assertEquals(1, server.queries().size(), server.queries().toString());
                }
            } finally {
                chats.forEach(Chat::close);
            }
        }
    }

    @Test
    void theAnswerHoldsUntilTheNextRefresh() throws Exception {
        try (FeatureServer server = new FeatureServer(); Chat chat = newChat(server.endpoint)) {
            waitFor("v0", () -> sendVersion(chat).equals("7"));
            server.set(200, "{\"features\":{}}", 0);
            try (Chat other = newChat(server.endpoint)) {
                Thread.sleep(300);
                assertEquals(1, server.queries().size(), server.queries().toString());
                assertEquals("7", sendVersion(other), "the later chat takes the latest answer");
                assertEquals("7", sendVersion(chat), "the first chat's answer holds until the refresh");
            }
        }
    }

    @Test
    void anyFailureLeavesSendsOnV1() throws Exception {
        Object[][] cases = {
            {404, "{\"features\":{\"v1_send\":false}}", 0L},
            {500, "{\"features\":{\"v1_send\":false}}", 0L},
            {200, "not json", 0L},
            {200, "{\"v1_send\":false}", 0L},
            {200, "{\"features\":{\"v1_send\":\"false\"}}", 0L},
            {200, "{\"features\":{\"v1_send\":false}}" + repeat(" ", 64 * 1024), 0L},
            {200, "{\"features\":{\"v1_send\":false}}", 1000L},
        };
        for (Object[] c : cases) {
            int status = (int) c[0];
            String body = (String) c[1];
            long delayMs = (long) c[2];
            String label = status + " " + body.length() + " bytes " + delayMs + " ms";
            try (FeatureServer server = new FeatureServer()) {
                server.set(status, body, delayMs);
                try (Chat chat = newChat(server.endpoint, 500)) {
                    waitFor("the request (" + label + ")", () -> server.queries().size() == 1);
                    Thread.sleep(delayMs + 200);
                    assertEquals("10", sendVersion(chat), label);
                }
            }
        }
    }

    @Test
    void aFailedReadIsRetriedAndTheRetrysAnswerApplies() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(503, "{\"features\":{\"v1_send\":false}}", 0);
            try (Chat chat = newChat(server.endpoint, 2000)) {
                waitFor("the first request", () -> server.queries().size() == 1);
                server.set(200, "{\"features\":{\"v1_send\":false}}", 0);
                assertEquals("10", sendVersion(chat), "the failed read keeps default v1");
                waitFor("v0 from the retry", () -> "7".equals(sendVersion(chat)));
                assertEquals(2, server.queries().size(), server.queries().toString());
            }
        }
    }

    @Test
    void anUnreachableEndpointLeavesSendsOnV1() throws Exception {
        String endpoint;
        try (FeatureServer server = new FeatureServer()) {
            endpoint = server.endpoint;
        }
        try (Chat chat = newChat(endpoint, 500)) {
            Thread.sleep(700);
            assertEquals("10", sendVersion(chat));
        }
    }

    @Test
    void aRequestStillOpenAtItsTimeoutFails() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 3000);
            try (Chat chat = newChat(server.endpoint, 300)) {
                Thread.sleep(1000);
                assertEquals("10", sendVersion(chat));
                assertEquals(1, server.queries().size());
            }
        }
    }

    /** A chat that nothing references once this returns. */
    private static void startUnreferencedChat(String endpoint) throws Exception {
        newChat(endpoint);
    }

    @Test
    void aRequestEndsSafelyForAClosedOrCollectedChat() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 800);
            newChat(server.endpoint).close();
            startUnreferencedChat(server.endpoint);
            System.gc();
            try (Chat kept = newChat(server.endpoint)) {
                waitFor("v0", () -> sendVersion(kept).equals("7"));
                assertEquals(1, server.queries().size());
            }
        }
    }

    @Test
    void aChatCreatedAfterTheLastOneIsGoneTakesItsAnswer() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 1000);
            try (Chat first = newChat(server.endpoint)) {
                assertEquals("10", sendVersion(first), "sent before the answer");
            }
            Thread.sleep(1500);
            for (int i = 0; i < 5; i++) {
                try (Chat chat = newChat(server.endpoint)) {
                    assertEquals("7", sendVersion(chat), "the first send of a chat created after the answer");
                }
            }
            Thread.sleep(200);
            assertEquals(1, server.queries().size());
        }
    }

    @Test
    void aChatThatTakesAKeptAnswerFollowsItsRefresh() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 200);
            newChat(server.endpoint, 2000, Duration.ofSeconds(2)).close();
            Thread.sleep(600);
            try (Chat chat = newChat(server.endpoint, 2000, Duration.ofSeconds(2))) {
                assertEquals("7", sendVersion(chat), "the kept answer");
                assertEquals(1, server.queries().size(), "no request before the refresh is due");
                server.set(200, "{\"features\":{}}", 0);
                waitFor("v1 after the refresh", () -> sendVersion(chat).equals("10"));
                assertEquals(2, server.queries().size());
            }
        }
    }

    @Test
    void aKeptAnswerAgesOutAtTheRefreshInterval() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.set(200, "{\"features\":{\"v1_send\":false}}", 800);
            newChat(server.endpoint, 2000, Duration.ofMillis(500)).close();
            Thread.sleep(2000);
            assertEquals(1, server.queries().size(), "no chat, no refresh");
            try (Chat late = newChat(server.endpoint, 2000, Duration.ofMillis(500))) {
                assertEquals("10", sendVersion(late), "an answer older than the refresh interval is none");
                waitFor("v0 from its own read", () -> sendVersion(late).equals("7"));
                assertEquals(2, server.queries().size());
            }
        }
    }

    @Test
    void theReadSendsNoCookiesOrCredentials() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.setCookie("session=from-the-first-answer; Path=/");
            try (Chat chat = newChat(server.endpoint, 2000, Duration.ofMillis(200))) {
                waitFor("the first answer", () -> sendVersion(chat).equals("7"));
                waitFor("a refresh after the cookie", () -> server.queries().size() >= 2);
            }
            for (Headers headers : server.headers()) {
                assertNull(headers.getFirst("Cookie"), "the read sends no cookie");
                assertNull(headers.getFirst("Authorization"), "the read sends no credentials");
            }
        }
    }

    @Test
    void theReadTakesNoCookiesOrCredentialsFromTheJvm() throws Exception {
        CookieHandler cookieHandler = CookieHandler.getDefault();
        Authenticator authenticator = defaultAuthenticator();
        AtomicInteger asked = new AtomicInteger();
        try (FeatureServer server = new FeatureServer()) {
            CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
            HttpCookie cookie = new HttpCookie("session", "from-the-application");
            cookie.setPath("/");
            cookie.setVersion(0);
            cookies.getCookieStore().add(URI.create(server.endpoint), cookie);
            CookieHandler.setDefault(cookies);
            Authenticator.setDefault(new Authenticator() {
                @Override
                protected PasswordAuthentication getPasswordAuthentication() {
                    asked.incrementAndGet();
                    return new PasswordAuthentication("application", "secret".toCharArray());
                }
            });

            server.setCookie("session=from-the-answer; Path=/");
            server.challenge("Basic realm=\"features\"");
            try (Chat chat = newChat(server.endpoint)) {
                waitFor("the request", () -> !server.queries().isEmpty());
                // The core retries a failed read a second later; a request before that would be
                // the HTTP stack's own, with the Authenticator's credentials.
                Thread.sleep(500);
                assertEquals(1, server.queries().size(), "a 401 is a failed read, not one to repeat with credentials");
                server.set(200, "{\"features\":{\"v1_send\":false}}", 0);
                waitFor("v0 from the retry, after the answer's cookie", () -> sendVersion(chat).equals("7"));
                assertEquals(2, server.queries().size(), server.queries().toString());
            }
            assertEquals(0, asked.get(), "the JVM's Authenticator is not asked for credentials");
            for (Headers headers : server.headers()) {
                assertNull(headers.getFirst("Cookie"), "the read sends none of the JVM's cookies");
                assertNull(headers.getFirst("Authorization"), "the read sends no credentials");
            }
            assertEquals(
                    listOf("session=from-the-application"),
                    cookies.getCookieStore().getCookies().stream()
                            .map(HttpCookie::toString)
                            .collect(Collectors.toList()),
                    "the answer's cookie is not stored");
        } finally {
            CookieHandler.setDefault(cookieHandler);
            Authenticator.setDefault(authenticator);
        }
    }

    @Test
    void aRedirectIsNotFollowed() throws Exception {
        try (FeatureServer server = new FeatureServer()) {
            server.redirect();
            try (Chat chat = newChat(server.endpoint, 500)) {
                waitFor("the request", () -> server.queries().size() == 1);
                Thread.sleep(700);
                assertEquals("10", sendVersion(chat), "a redirect is a failed read");
                assertEquals(0, server.followedRedirects(), "the redirect is not followed");
            }
        }
    }
}
