package com.x.chatxdk;

import static com.x.chatxdk.TestCompat.*;
import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Authenticator;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The GET of the feature switches as {@link FeatureHttp} writes and reads it, against local
 * servers that record the bytes of each request and answer with the bytes a test gives them.
 */
class FeatureHttpTest {

    private static final String PASSWORD = "feature-http-test";

    /** The host of a URL that only a proxy can take a request for: nothing resolves the name. */
    private static final String PROXY_ONLY_HOST = "features.invalid";

    @TempDir
    static Path keys;

    /** A certificate for 127.0.0.1, where the servers of these tests listen. */
    private static KeyStore rightName;

    /** A certificate for another host. */
    private static KeyStore otherName;

    private static SSLContext jvmTls;

    /** The JVM trusts {@link #rightName} and {@link #otherName} while these tests run. */
    @BeforeAll
    static void trustTheTestCertificates() throws Exception {
        rightName = certificate("right-name", "ip:127.0.0.1");
        otherName = certificate("other-name", "dns:" + PROXY_ONLY_HOST);
        KeyStore trusted = KeyStore.getInstance(KeyStore.getDefaultType());
        trusted.load(null, null);
        trusted.setCertificateEntry("right-name", rightName.getCertificate("right-name"));
        trusted.setCertificateEntry("other-name", otherName.getCertificate("other-name"));
        TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(trusted);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(null, trust.getTrustManagers(), null);
        jvmTls = SSLContext.getDefault();
        SSLContext.setDefault(tls);
    }

    @AfterAll
    static void restoreTheJvmsTls() {
        if (jvmTls != null) {
            SSLContext.setDefault(jvmTls);
        }
    }

    /** A new key and its self-signed certificate for {@code subjectAlternativeName}, from keytool. */
    private static KeyStore certificate(String alias, String subjectAlternativeName) throws Exception {
        Path file = keys.resolve(alias + ".p12");
        Process keytool = new ProcessBuilder(
                        Paths.get(System.getProperty("java.home"), "bin", "keytool").toString(),
                        "-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
                        "-validity", "2", "-dname", "CN=" + alias, "-ext", "SAN=" + subjectAlternativeName,
                        "-storetype", "PKCS12", "-keystore", file.toString(),
                        "-storepass", PASSWORD, "-keypass", PASSWORD)
                .redirectErrorStream(true)
                .start();
        String output = new String(readAll(keytool.getInputStream()), StandardCharsets.UTF_8);
        assertEquals(0, keytool.waitFor(), output);
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            store.load(in, PASSWORD.toCharArray());
        }
        return store;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = in.read(buffer)) >= 0) {
            bytes.write(buffer, 0, read);
        }
        return bytes.toByteArray();
    }

    private static Thread daemon(Runnable work) {
        Thread thread = new Thread(work);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    /** A request's line and headers, with the empty line that ends them. */
    private static String readRequest(InputStream in) throws IOException {
        StringBuilder request = new StringBuilder();
        int b;
        while (request.indexOf("\r\n\r\n") < 0 && (b = in.read()) >= 0) {
            request.append((char) b);
        }
        return request.toString();
    }

    /**
     * A server that records each request and answers it with {@code answer}, byte for byte, with
     * a pause before each byte when it is given one.
     */
    private static final class RawServer implements AutoCloseable {
        private final ServerSocket listener = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        final List<String> requests = Collections.synchronizedList(new ArrayList<>());
        final String authority = "127.0.0.1:" + listener.getLocalPort();
        final InetSocketAddress address = new InetSocketAddress("127.0.0.1", listener.getLocalPort());

        RawServer(String answer) throws IOException {
            this(answer, 0);
        }

        RawServer(String answer, long pauseMs) throws IOException {
            byte[] bytes = answer.getBytes(StandardCharsets.ISO_8859_1);
            daemon(() -> {
                while (!listener.isClosed()) {
                    try (Socket connection = listener.accept()) {
                        requests.add(readRequest(connection.getInputStream()));
                        OutputStream out = connection.getOutputStream();
                        if (pauseMs == 0) {
                            out.write(bytes);
                        }
                        for (int i = 0; pauseMs > 0 && i < bytes.length; i++) {
                            Thread.sleep(pauseMs);
                            out.write(bytes[i]);
                            out.flush();
                        }
                        out.flush();
                    } catch (IOException | InterruptedException e) {
                        // The client or the listener closed.
                    }
                }
            });
        }

        @Override
        public void close() throws IOException {
            listener.close();
        }
    }

    /** An HTTP proxy that records each CONNECT and opens the tunnel it asks for. */
    private static final class TunnelProxy implements AutoCloseable {
        private final ServerSocket listener = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        final List<String> requests = Collections.synchronizedList(new ArrayList<>());
        final InetSocketAddress address = new InetSocketAddress("127.0.0.1", listener.getLocalPort());

        TunnelProxy() throws IOException {
            daemon(() -> {
                while (!listener.isClosed()) {
                    try {
                        Socket client = listener.accept();
                        daemon(() -> tunnel(client));
                    } catch (IOException e) {
                        // The listener closed.
                    }
                }
            });
        }

        private void tunnel(Socket accepted) {
            try (Socket client = accepted) {
                String request = readRequest(client.getInputStream());
                requests.add(request);
                String[] target = request.split(" ")[1].split(":");
                try (Socket server = new Socket(Proxy.NO_PROXY)) {
                    server.connect(new InetSocketAddress(target[0], Integer.parseInt(target[1])));
                    client.getOutputStream()
                            .write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    daemon(() -> copy(client, server));
                    copy(server, client);
                }
            } catch (IOException e) {
                // The client or the server closed.
            }
        }

        private static void copy(Socket from, Socket to) {
            try {
                InputStream in = from.getInputStream();
                OutputStream out = to.getOutputStream();
                byte[] buffer = new byte[4096];
                int read;
                while ((read = in.read(buffer)) >= 0) {
                    out.write(buffer, 0, read);
                    out.flush();
                }
            } catch (IOException e) {
                // Either end closed.
            }
        }

        @Override
        public void close() throws IOException {
            listener.close();
        }
    }

    /** A TLS server with {@code certificate} that answers each GET with 200 and "tls". */
    private static final class TlsServer implements AutoCloseable {
        private final HttpsServer server;
        final List<String> queries = Collections.synchronizedList(new ArrayList<>());
        final String authority;

        TlsServer(KeyStore certificate) throws Exception {
            KeyManagerFactory key = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            key.init(certificate, PASSWORD.toCharArray());
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(key.getKeyManagers(), null, null);
            server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.setHttpsConfigurator(new HttpsConfigurator(tls));
            server.createContext("/", exchange -> {
                queries.add(String.valueOf(exchange.getRequestURI().getRawQuery()));
                byte[] body = "tls".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
            });
            server.start();
            authority = "127.0.0.1:" + server.getAddress().getPort();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    /**
     * Run {@code test} while the JVM's default ProxySelector sends the requests for
     * {@code authority} to {@code proxy} and every other where it sent them before.
     */
    private static void withProxy(String authority, Proxy proxy, Step test) throws Exception {
        ProxySelector before = ProxySelector.getDefault();
        ProxySelector.setDefault(new ProxySelector() {
            @Override
            public List<Proxy> select(URI uri) {
                if (authority.equals(uri.getRawAuthority())) {
                    return listOf(proxy);
                }
                return before == null ? listOf(Proxy.NO_PROXY) : before.select(uri);
            }

            @Override
            public void connectFailed(URI uri, SocketAddress address, IOException e) {}
        });
        try {
            test.run();
        } finally {
            ProxySelector.setDefault(before);
        }
    }

    private interface Step {
        void run() throws Exception;
    }

    private static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(work -> {
        Thread thread = new Thread(work);
        thread.setDaemon(true);
        return thread;
    });

    private static FeatureHttp.Answer get(String url, int maxBytes) throws Exception {
        return FeatureHttp.get(url, 5000, maxBytes, TIMER);
    }

    private static FeatureHttp.Answer get(String url) throws Exception {
        return get(url, 64 * 1024);
    }

    private static String text(FeatureHttp.Answer answer) {
        return new String(answer.body, StandardCharsets.ISO_8859_1);
    }

    @Test
    void theRequestIsItsLineAndFourHeaders() throws Exception {
        try (RawServer server = new RawServer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")) {
            FeatureHttp.Answer answer = get("http://" + server.authority + "/2/chat/features?bucket=1001");
            assertEquals(200, answer.status);
            assertEquals("{}", text(answer));
            assertEquals(
                    listOf("GET /2/chat/features?bucket=1001 HTTP/1.1\r\n"
                            + "Host: " + server.authority + "\r\n"
                            + "Accept: application/json\r\n"
                            + "Accept-Encoding: identity\r\n"
                            + "Connection: close\r\n\r\n"),
                    server.requests);
        }
    }

    @Test
    void aBodyIsReadByItsLengthByItsChunksOrToTheEnd() throws Exception {
        String[][] cases = {
            {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello, and more", "200 hello"},
            {"HTTP/1.1 200 OK\r\ncontent-length:5\r\n\r\nhello", "200 hello"},
            {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;name=value\r\nlo\r\n0\r\n\r\n", "200 hello"},
            {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\nTrailer: 1\r\n\r\n", "200 0123456789"},
            {"HTTP/1.0 200 OK\r\n\r\nhello", "200 hello"},
            {"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", "200 "},
            {"HTTP/1.1 103 Early Hints\r\nLink: </style>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", "200 hello"},
            {"HTTP/1.1 204 No Content\r\n\r\n", "204 "},
            {"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\ngone", "404 gone"},
            {"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n", "302 "},
            {"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"features\"\r\nContent-Length: 0\r\n\r\n", "401 "},
        };
        for (String[] c : cases) {
            try (RawServer server = new RawServer(c[0])) {
                FeatureHttp.Answer answer = get("http://" + server.authority + "/2/chat/features");
                assertEquals(c[1], answer.status + " " + text(answer), c[0]);
                assertEquals(1, server.requests.size(), c[0]);
            }
        }
    }

    @Test
    void aBodyIsReadToOneBytePastTheLimit() throws Exception {
        String body = repeat("0123456789", 10);
        String[] answers = {
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + body,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n" + body + "\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n" + body.substring(0, 16) + "\r\n54\r\n"
                    + body.substring(16) + "\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n" + body,
        };
        for (String answer : answers) {
            try (RawServer server = new RawServer(answer)) {
                String url = "http://" + server.authority + "/2/chat/features";
                assertEquals(body.substring(0, 17), text(get(url, 16)), answer);
                assertEquals(body, text(get(url, 100)), answer);
            }
        }
    }

    @Test
    void anAnswerCutShortOrMalformedIsNone() throws Exception {
        String[] answers = {
            "",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 4\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: five\r\n\r\nhello",
            "HTTP/2 200\r\n\r\nhello",
            "HTTP/1.1 2000 OK\r\n\r\nhello",
            "hello\r\n\r\n",
            "HTTP/1.1 200 OK\r\nPadding: " + repeat("0123456789", 7000) + "\r\nContent-Length: 5\r\n\r\nhello",
        };
        for (String answer : answers) {
            try (RawServer server = new RawServer(answer)) {
                String label = answer.length() > 80 ? answer.substring(0, 80) : answer;
                assertThrows(IOException.class, () -> get("http://" + server.authority + "/2/chat/features"), label);
                assertEquals(1, server.requests.size(), label);
            }
        }
    }

    @Test
    void anAnswerThatKeepsComingEndsAtTheTimeout() throws Exception {
        String[] answers = {
            "HTTP/1.1 200 OK\r\nPadding: " + repeat("0123456789", 20) + "\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\n\r\n" + repeat("0123456789", 20),
        };
        for (String answer : answers) {
            // A byte every 40 ms: no wait for the next one is long, and the whole answer takes 8 s.
            try (RawServer server = new RawServer(answer, 40)) {
                long started = System.nanoTime();
                assertThrows(
                        IOException.class,
                        () -> FeatureHttp.get("http://" + server.authority + "/2/chat/features", 400, 1024, TIMER),
                        answer);
                long tookMs = (System.nanoTime() - started) / 1_000_000;
                assertTrue(tookMs >= 300 && tookMs < 2000, "ended after " + tookMs + " ms");
            }
        }
    }

    @Test
    void aUrlThatIsNotHttpOrHasNoHostIsRefused() {
        for (String url : listOf("ftp://127.0.0.1/2/chat/features", "http:/2/chat/features", "file:///2/chat/features")) {
            assertThrows(IOException.class, () -> get(url), url);
        }
    }

    @Test
    void aPlainRequestGoesToTheHttpProxyOfTheDefaultProxySelectorWithItsWholeUrl() throws Exception {
        try (RawServer proxy = new RawServer("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nproxied")) {
            withProxy(PROXY_ONLY_HOST, new Proxy(Proxy.Type.HTTP, proxy.address), () -> {
                FeatureHttp.Answer answer = get("http://" + PROXY_ONLY_HOST + "/2/chat/features?bucket=1001");
                assertEquals("200 proxied", answer.status + " " + text(answer));
            });
            assertEquals(
                    listOf("GET http://" + PROXY_ONLY_HOST + "/2/chat/features?bucket=1001 HTTP/1.1\r\n"
                            + "Host: " + PROXY_ONLY_HOST + "\r\n"
                            + "Accept: application/json\r\n"
                            + "Accept-Encoding: identity\r\n"
                            + "Connection: close\r\n\r\n"),
                    proxy.requests);
        }
    }

    @Test
    void aProxyThatIsNotAnHttpProxyIsNotUsed() throws Exception {
        try (RawServer server = new RawServer("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndirect");
                RawServer socks = new RawServer("")) {
            withProxy(server.authority, new Proxy(Proxy.Type.SOCKS, socks.address), () -> {
                assertEquals("direct", text(get("http://" + server.authority + "/2/chat/features")));
            });
            assertEquals(listOf(), socks.requests);
        }
    }

    @Test
    void aProxyThatAsksForCredentialsGetsNoneFromTheJvm() throws Exception {
        Authenticator authenticator = defaultAuthenticator();
        AtomicInteger asked = new AtomicInteger();
        Authenticator.setDefault(new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                asked.incrementAndGet();
                return new PasswordAuthentication("application", "secret".toCharArray());
            }
        });
        String challenge = "HTTP/1.1 407 Proxy Authentication Required\r\n"
                + "Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\r\n";
        try (RawServer proxy = new RawServer(challenge);
                TlsServer server = new TlsServer(rightName)) {
            Proxy http = new Proxy(Proxy.Type.HTTP, proxy.address);
            withProxy(PROXY_ONLY_HOST, http, () -> {
                assertEquals(407, get("http://" + PROXY_ONLY_HOST + "/2/chat/features").status);
            });
            withProxy(server.authority, http, () -> {
                assertThrows(IOException.class, () -> get("https://" + server.authority + "/2/chat/features"));
            });
            assertEquals(2, proxy.requests.size(), proxy.requests.toString());
            for (String request : proxy.requests) {
                assertFalse(request.toLowerCase().contains("authorization"), request);
            }
            assertEquals(listOf(), server.queries);
            assertEquals(0, asked.get(), "the JVM's Authenticator is not asked for credentials");
        } finally {
            Authenticator.setDefault(authenticator);
        }
    }

    @Test
    void tlsReachesAServerWhoseCertificateNamesItsHost() throws Exception {
        try (TlsServer server = new TlsServer(rightName)) {
            FeatureHttp.Answer answer = get("https://" + server.authority + "/2/chat/features?bucket=1001");
            assertEquals("200 tls", answer.status + " " + text(answer));
            assertEquals(listOf("bucket=1001"), server.queries);
        }
    }

    @Test
    void tlsRefusesATrustedCertificateThatNamesAnotherHost() throws Exception {
        try (TlsServer server = new TlsServer(otherName)) {
            assertThrows(SSLException.class, () -> get("https://" + server.authority + "/2/chat/features"));
            assertEquals(listOf(), server.queries);
        }
    }

    @Test
    void tlsRefusesACertificateTheJvmDoesNotTrust() throws Exception {
        SSLContext trusting = SSLContext.getDefault();
        SSLContext.setDefault(jvmTls);
        try (TlsServer server = new TlsServer(rightName)) {
            assertThrows(SSLException.class, () -> get("https://" + server.authority + "/2/chat/features"));
            assertEquals(listOf(), server.queries);
        } finally {
            SSLContext.setDefault(trusting);
        }
    }

    @Test
    void aTlsRequestGoesThroughATunnelOfTheHttpProxy() throws Exception {
        try (TlsServer server = new TlsServer(rightName);
                TlsServer misnamed = new TlsServer(otherName);
                TunnelProxy proxy = new TunnelProxy()) {
            Proxy http = new Proxy(Proxy.Type.HTTP, proxy.address);
            withProxy(server.authority, http, () -> {
                FeatureHttp.Answer answer = get("https://" + server.authority + "/2/chat/features?bucket=1001");
                assertEquals("200 tls", answer.status + " " + text(answer));
            });
            assertEquals(listOf("bucket=1001"), server.queries);
            assertEquals(
                    listOf("CONNECT " + server.authority + " HTTP/1.1\r\nHost: " + server.authority + "\r\n\r\n"),
                    proxy.requests);

            withProxy(misnamed.authority, http, () -> {
                assertThrows(SSLException.class, () -> get("https://" + misnamed.authority + "/2/chat/features"));
            });
            assertEquals(2, proxy.requests.size(), "the tunnel opened, and the certificate was still checked");
            assertEquals(listOf(), misnamed.queries);
        }
    }
}
