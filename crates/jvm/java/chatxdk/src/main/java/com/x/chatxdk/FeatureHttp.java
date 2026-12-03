package com.x.chatxdk;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * The GET of a chat's feature switches, written to a socket and read back here, so that nothing
 * the application has set for the whole JVM reaches it. {@link java.net.HttpURLConnection} would
 * send the cookies of the default {@link java.net.CookieHandler}, store the answer's cookies
 * there, send the credentials the JVM has cached for the host, and answer a 401 with the default
 * {@link java.net.Authenticator}'s, and Java 8 can turn none of that off for one connection.
 * Here the request is the request line and the headers {@link #get} writes, every status is an
 * answer to hand back, and nothing an answer sets is kept.
 *
 * <p>The default {@link ProxySelector} still routes the request: through its first choice when
 * that is an HTTP proxy, with no credentials for it, and directly otherwise. TLS is the default
 * {@link SSLContext}'s, with the certificate checked against the host name.
 */
final class FeatureHttp {
    private static final byte[] EMPTY = new byte[0];

    /** The most bytes an answer's status line and headers may take. */
    private static final int MAX_HEAD_BYTES = 64 * 1024;

    /** The most bytes the line that gives a chunk's size may take. */
    private static final int MAX_CHUNK_LINE_BYTES = 1024;

    private static final Pattern STATUS_LINE = Pattern.compile("HTTP/1\\.[01] (\\d{3})(?: .*)?");

    private static final Pattern CHUNK_SIZE = Pattern.compile("([0-9A-Fa-f]{1,8})\\s*(?:;.*)?");

    private FeatureHttp() {}

    /** A complete answer: its status, and its body up to one byte past the limit. */
    static final class Answer {
        final int status;
        final byte[] body;

        Answer(int status, byte[] body) {
            this.status = status;
            this.body = body;
        }
    }

    /**
     * GET {@code url} within {@code timeoutMs} in all. Throws unless a complete answer arrives in
     * that time: {@code timer} closes the socket at the timeout, which ends the GET wherever it
     * waits, be it to connect, in the TLS handshake, or for the next bytes of an answer that
     * keeps coming.
     */
    static Answer get(String url, int timeoutMs, int maxBytes, ScheduledExecutorService timer) throws Exception {
        // With NO_PROXY the socket looks for no SOCKS proxy of its own.
        Socket socket = new Socket(Proxy.NO_PROXY);
        ScheduledFuture<?> timeout = timer.schedule(() -> close(socket), timeoutMs, TimeUnit.MILLISECONDS);
        try {
            return get(socket, URI.create(url), timeoutMs, maxBytes);
        } finally {
            timeout.cancel(false);
            close(socket);
        }
    }

    private static void close(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
            // The socket is closed as far as it can be.
        }
    }

    private static Answer get(Socket socket, URI uri, int timeoutMs, int maxBytes) throws Exception {
        boolean secure = "https".equalsIgnoreCase(uri.getScheme());
        if ((!secure && !"http".equalsIgnoreCase(uri.getScheme())) || uri.getHost() == null) {
            throw new IOException("not an http or https URL");
        }
        // The host of an IPv6 URL keeps its brackets, which belong in a header and not in an address.
        String authorityHost = uri.getHost();
        String host = authorityHost.startsWith("[")
                ? authorityHost.substring(1, authorityHost.length() - 1)
                : authorityHost;
        int port = uri.getPort() != -1 ? uri.getPort() : secure ? 443 : 80;
        String authority = uri.getPort() == -1 ? authorityHost : authorityHost + ":" + port;
        String target = (uri.getRawPath().isEmpty() ? "/" : uri.getRawPath())
                + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());

        InetSocketAddress proxy = httpProxy(uri);
        // Should the timer run late, no single wait outlasts the timeout either.
        socket.setSoTimeout(timeoutMs);
        socket.connect(proxy != null ? proxy : new InetSocketAddress(host, port), timeoutMs);
        Socket connection = socket;
        if (secure) {
            if (proxy != null) {
                openTunnel(socket, authorityHost + ":" + port);
            }
            connection = startTls(socket, host, port);
        } else if (proxy != null) {
            // Without a tunnel the proxy needs the whole URL.
            target = "http://" + authority + target;
        }

        String request = "GET " + target + " HTTP/1.1\r\n"
                + "Host: " + authority + "\r\n"
                + "Accept: application/json\r\n"
                + "Accept-Encoding: identity\r\n"
                + "Connection: close\r\n\r\n";
        connection.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
        connection.getOutputStream().flush();

        InputStream in = new BufferedInputStream(connection.getInputStream());
        String[] head;
        int status;
        do {
            head = readHead(in);
            status = status(head);
        } while (status < 200);
        return new Answer(status, readBody(in, head, status, maxBytes + 1));
    }

    /**
     * The HTTP proxy the default {@link ProxySelector} puts first for {@code uri}, or null to
     * connect directly.
     */
    private static InetSocketAddress httpProxy(URI uri) {
        ProxySelector selector = ProxySelector.getDefault();
        List<Proxy> proxies = selector == null ? null : selector.select(uri);
        if (proxies == null || proxies.isEmpty() || proxies.get(0).type() != Proxy.Type.HTTP) {
            return null;
        }
        InetSocketAddress address = (InetSocketAddress) proxies.get(0).address();
        return address.isUnresolved()
                ? new InetSocketAddress(address.getHostString(), address.getPort())
                : address;
    }

    /** Ask the HTTP proxy on {@code socket} for a tunnel to {@code target}, a host and its port. */
    private static void openTunnel(Socket socket, String target) throws IOException {
        String request = "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n";
        socket.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
        // Read from the socket itself: a buffer could take bytes of the tunnel with the answer.
        int status = status(readHead(socket.getInputStream()));
        if (status < 200 || status > 299) {
            throw new IOException("the proxy answered CONNECT with " + status);
        }
    }

    /** TLS over {@code socket} with the server's certificate checked against {@code host}. */
    private static Socket startTls(Socket socket, String host, int port) throws Exception {
        SSLSocket tls = (SSLSocket) SSLContext.getDefault().getSocketFactory().createSocket(socket, host, port, true);
        // An SSLSocket checks only that the certificate is trusted unless it is told to check
        // the name too.
        SSLParameters parameters = tls.getSSLParameters();
        parameters.setEndpointIdentificationAlgorithm("HTTPS");
        tls.setSSLParameters(parameters);
        tls.startHandshake();
        return tls;
    }

    /** The lines of the status line and headers at {@code in}, read to the empty line after them. */
    private static String[] readHead(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int lineEnds = 0;
        while (lineEnds < 2) {
            int b = in.read();
            if (b < 0 || head.size() == MAX_HEAD_BYTES) {
                throw new IOException("no complete status line and headers");
            }
            if (b == '\n') {
                lineEnds++;
            } else if (b != '\r') {
                lineEnds = 0;
            }
            head.write(b);
        }
        return head.toString(StandardCharsets.ISO_8859_1.name()).split("\r?\n");
    }

    private static int status(String[] head) throws IOException {
        Matcher line = STATUS_LINE.matcher(head.length == 0 ? "" : head[0]);
        if (!line.matches()) {
            throw new IOException("not an HTTP/1 status line");
        }
        return Integer.parseInt(line.group(1));
    }

    /** The value of the header {@code name}, or null when {@code head} has none. */
    private static String header(String[] head, String name) throws IOException {
        String value = null;
        for (int i = 1; i < head.length; i++) {
            int colon = head[i].indexOf(':');
            if (colon > 0 && head[i].substring(0, colon).equalsIgnoreCase(name)) {
                if (value != null) {
                    throw new IOException("more than one " + name);
                }
                value = head[i].substring(colon + 1).trim();
            }
        }
        return value;
    }

    /**
     * The body after {@code head}, read to its end or to {@code limit} bytes. Throws when the
     * connection ends before the body does.
     */
    private static byte[] readBody(InputStream in, String[] head, int status, int limit) throws IOException {
        if (status == 204 || status == 304) {
            return EMPTY;
        }
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        String coding = header(head, "transfer-encoding");
        String length = header(head, "content-length");
        if (coding != null) {
            if (!coding.equalsIgnoreCase("chunked")) {
                throw new IOException("unknown transfer coding");
            }
            long size;
            while (body.size() < limit && (size = chunkSize(in)) > 0) {
                copy(in, body, size, limit);
                if (body.size() < limit && !readLine(in).isEmpty()) {
                    throw new IOException("no line end after a chunk");
                }
            }
        } else if (length != null) {
            if (!length.matches("\\d{1,18}")) {
                throw new IOException("not a content length");
            }
            copy(in, body, Long.parseLong(length), limit);
        } else {
            copy(in, body, -1, limit);
        }
        return body.toByteArray();
    }

    /**
     * Move {@code count} bytes from {@code in} to {@code body}, or every byte up to the end of
     * {@code in} when {@code count} is negative, and stop once {@code body} holds {@code limit}.
     */
    private static void copy(InputStream in, ByteArrayOutputStream body, long count, int limit) throws IOException {
        byte[] buffer = new byte[4096];
        while (count != 0 && body.size() < limit) {
            int most = Math.min(buffer.length, limit - body.size());
            int read = in.read(buffer, 0, count < 0 ? most : (int) Math.min(most, count));
            if (read < 0) {
                if (count < 0) {
                    return;
                }
                throw new EOFException("the body ended early");
            }
            body.write(buffer, 0, read);
            if (count > 0) {
                count -= read;
            }
        }
    }

    /** The size of the chunk that starts at {@code in}; 0 for the last one. */
    private static long chunkSize(InputStream in) throws IOException {
        Matcher line = CHUNK_SIZE.matcher(readLine(in));
        if (!line.matches()) {
            throw new IOException("not a chunk size");
        }
        return Long.parseLong(line.group(1), 16);
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != '\n') {
            if (b < 0 || line.size() == MAX_CHUNK_LINE_BYTES) {
                throw new IOException("no complete line");
            }
            line.write(b);
        }
        String text = line.toString(StandardCharsets.ISO_8859_1.name());
        return text.endsWith("\r") ? text.substring(0, text.length() - 1) : text;
    }
}
