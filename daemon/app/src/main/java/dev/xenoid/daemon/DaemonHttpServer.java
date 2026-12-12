package dev.xenoid.daemon;

import org.json.JSONObject;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** Loopback HTTP transport; admission and long operations have independent bounded lanes. */
final class DaemonHttpServer implements Closeable {
    interface Router {
        boolean authorized(String path, String controlToken, String agentToken);
        int bodyLimit(String method, String path);
        Response dispatch(String method, String path, String body, int rootBudgetMs);
        void stream(Socket client, String body) throws IOException;
        void input(Socket client) throws IOException;
    }

    static final class Response {
        final int status;
        final Map<String, Object> body;
        final String contentType;
        final byte[] bytes;

        Response(int status, Map<String, Object> body) {
            this.status = status;
            this.body = body;
            this.contentType = "application/json";
            this.bytes = null;
        }

        Response(int status, String contentType, byte[] bytes) {
            this.status = status;
            this.body = null;
            this.contentType = contentType;
            this.bytes = bytes;
        }
    }

    private static final int MAX_HEADER_LINE_BYTES = 8192;
    private static final int MAX_HEADER_BYTES = 32768;
    private static final long HEADER_READ_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(5);
    private static final long SOURCE_READ_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(15);
    private static final long KEYBOX_CHECK_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(20);
    private final ServerSocket listener;
    private final Router router;
    private final ThreadPoolExecutor fastPool = pool(16, 64, "xenoid-http");
    private final ThreadPoolExecutor probePool = pool(6, 16, "xenoid-http-probe");
    private final ThreadPoolExecutor longOpPool = pool(4, 8, "xenoid-http-long");
    private final ThreadPoolExecutor streamPool = pool(2, 4, "xenoid-http-stream");
    private final ThreadPoolExecutor inputPool = pool(4, 16, "xenoid-http-input");
    private final Set<Client> clients = Collections.newSetFromMap(
            new ConcurrentHashMap<Client, Boolean>());
    private Thread acceptThread;

    DaemonHttpServer(ServerSocket listener, Router router) {
        this.listener = listener;
        this.router = router;
    }

    synchronized void start() {
        if (acceptThread != null || listener.isClosed()) throw new IllegalStateException();
        acceptThread = new Thread(this::acceptClients, "xenoid-http-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    private static ThreadPoolExecutor pool(int workers, int capacity, String name) {
        return new ThreadPoolExecutor(workers, workers, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(capacity), runnable -> {
                    Thread thread = new Thread(runnable, name);
                    thread.setDaemon(true);
                    return thread;
                }, new ThreadPoolExecutor.AbortPolicy());
    }

    @Override public void close() {
        try { listener.close(); } catch (IOException ignored) { }
        fastPool.shutdownNow();
        probePool.shutdownNow();
        longOpPool.shutdownNow();
        streamPool.shutdownNow();
        inputPool.shutdownNow();
        for (Client client : clients) client.close();
    }

    private void acceptClients() {
        try {
            while (!listener.isClosed()) {
                Client client = new Client(listener.accept());
                clients.add(client);
                try {
                    fastPool.execute(client);
                } catch (RejectedExecutionException rejected) {
                    client.busy();
                }
            }
        } catch (IOException ignored) {
            close();
        }
    }

    private static boolean longOperation(String path) {
        return "/camera/source".equals(path) || "/camera/self-test/start".equals(path)
                || "/keybox/source".equals(path) || "/automation/run".equals(path)
                || "/fingerprint/apply".equals(path) || "/hide/apply".equals(path)
                || "/app/install".equals(path) || "/root/exec".equals(path)
                || "/ota/apply".equals(path)
                || "/google-identity/online-checkin".equals(path);
    }

    private static boolean probeOperation(String path) {
        return "/inspect/status".equals(path) || "/screen/screenshot".equals(path)
                || "/ui/hierarchy".equals(path) || "/location/verify".equals(path)
                || "/proxy/agent".equals(path);
    }

    private static boolean streamOperation(String path) {
        return "/stream/raw".equals(path);
    }

    private static boolean inputOperation(String path) {
        return "/input/raw".equals(path);
    }

    private final class Client implements Runnable {
        final Socket socket;
        final long headerDeadline = System.nanoTime() + HEADER_READ_TIMEOUT_NS;
        String method;
        String path;
        String body;
        long rootDeadline;

        Client(Socket socket) { this.socket = socket; }

        void close() {
            clients.remove(this);
            try { socket.close(); } catch (IOException ignored) { }
        }

        void busy() {
            try {
                writeResponse(socket.getOutputStream(), failure(503, "error", "daemon_busy"));
            } catch (IOException ignored) {
            } finally {
                body = null;
                close();
            }
        }

        @Override public void run() {
            boolean handedOff = false;
            try {
                if (method == null) handedOff = readRequest(this);
                else respond(this);
            } catch (HttpFailure | SocketTimeoutException ignored) {
                try {
                    writeResponse(socket.getOutputStream(), failure(400, "error", "invalid_request"));
                } catch (IOException closed) { }
            } catch (IOException ignored) {
            } finally {
                if (!handedOff) {
                    body = null;
                    close();
                }
            }
        }
    }

    private boolean readRequest(Client client) throws IOException, HttpFailure {
        Socket socket = client.socket;
        DeadlineInputStream timed = new DeadlineInputStream(socket, client.headerDeadline);
        InputStream input = new BufferedInputStream(timed);
        String requestLine = readHttpLine(input, 4096);
        if (requestLine == null) return false;
        String[] parts = requestLine.split(" ", -1);
        if (parts.length != 3 || !parts[0].matches("[A-Z]{1,8}")
                || parts[1].isEmpty() || parts[1].length() > 256 || parts[1].charAt(0) != '/'
                || parts[1].indexOf('?') >= 0 || parts[1].indexOf('#') >= 0
                || parts[1].indexOf('\t') >= 0
                || (!"HTTP/1.1".equals(parts[2]) && !"HTTP/1.0".equals(parts[2]))) {
            throw new HttpFailure();
        }
        String method = parts[0];
        String path = parts[1];
        boolean keyboxCheck = "POST".equals(method) && "/keybox/status".equals(path);
        if (keyboxCheck) {
            client.rootDeadline = client.headerDeadline - HEADER_READ_TIMEOUT_NS
                    + KEYBOX_CHECK_TIMEOUT_NS;
        }
        boolean timedRootRoute = "POST".equals(method)
                && ("/root/exec".equals(path) || "/app/install".equals(path));
        int contentLength = 0;
        boolean sawContentLength = false;
        String controlToken = null;
        String agentToken = null;
        int headerBytes = 0;
        for (int count = 0; count < 64; count++) {
            timed.checkDeadline();
            String line = readHttpLine(input, MAX_HEADER_LINE_BYTES);
            if (line == null) throw new HttpFailure();
            headerBytes += line.length() + 2;
            if (headerBytes > MAX_HEADER_BYTES) throw new HttpFailure();
            if (line.isEmpty()) break;
            int separator = line.indexOf(':');
            if (separator <= 0) throw new HttpFailure();
            for (int index = 0; index < separator; index++) {
                char value = line.charAt(index);
                if (!(value >= 'a' && value <= 'z') && !(value >= 'A' && value <= 'Z')
                        && !(value >= '0' && value <= '9')
                        && "!#$%&'*+-.^_`|~".indexOf(value) < 0) throw new HttpFailure();
            }
            String name = line.substring(0, separator).toLowerCase(Locale.ROOT);
            String value = line.substring(separator + 1).trim();
            if ("content-length".equals(name)) {
                if (sawContentLength) throw new HttpFailure();
                sawContentLength = true;
                contentLength = parseContentLength(value);
            } else if ("x-xenoid-token".equals(name)) {
                if (controlToken != null || value.length() > 256) throw new HttpFailure();
                controlToken = value;
            } else if ("x-xenoid-agent-token".equals(name)) {
                if (agentToken != null || value.length() > 128) throw new HttpFailure();
                agentToken = value;
            } else if (timedRootRoute && "x-xenoid-timeout-ms".equals(name)) {
                if (client.rootDeadline != 0) throw new HttpFailure();
                int timeout = parseContentLength(value);
                if (timeout < RootHelper.MIN_TIMEOUT_MS || timeout > RootHelper.MAX_TIMEOUT_MS) {
                    throw new HttpFailure();
                }
                // Include the elapsed header/body admission and dispatch queue time.
                client.rootDeadline = client.headerDeadline - HEADER_READ_TIMEOUT_NS
                        + TimeUnit.MILLISECONDS.toNanos(timeout);
            } else if ("transfer-encoding".equals(name)) {
                throw new HttpFailure();
            }
            if (count == 63) throw new HttpFailure();
        }
        timed.checkDeadline();
        if (!router.authorized(path, controlToken, agentToken)) {
            writeResponse(socket.getOutputStream(), failure(401, "errorCode",
                    "/proxy/agent".equals(path) ? "agent_rejected" : "unauthorized"));
            return false;
        }
        if (contentLength > router.bodyLimit(method, path)) {
            writeResponse(socket.getOutputStream(), failure(400, "error", "invalid_request_body"));
            return false;
        }
        timed.deadline = System.nanoTime() + ("/proxy/source".equals(path)
                ? SOURCE_READ_TIMEOUT_NS : HEADER_READ_TIMEOUT_NS);
        if (client.rootDeadline != 0) timed.deadline = Math.min(timed.deadline, client.rootDeadline);
        String body;
        if (contentLength == 0) {
            body = "";
        } else {
            byte[] bytes = new byte[contentLength];
            try {
                int offset = 0;
                while (offset < contentLength) {
                    timed.checkDeadline();
                    int read = input.read(bytes, offset, contentLength - offset);
                    if (read < 0) throw new HttpFailure();
                    offset += read;
                }
                body = StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT)
                        .decode(ByteBuffer.wrap(bytes)).toString();
            } catch (CharacterCodingException invalid) {
                throw new HttpFailure();
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        }
        client.method = method;
        client.path = path;
        client.body = body;
        if (inputOperation(path)) {
            if (!"POST".equals(method)) {
                writeResponse(socket.getOutputStream(), failure(400, "error", "invalid_request"));
                return false;
            }
            try {
                inputPool.execute(client);
                return true;
            } catch (RejectedExecutionException rejected) {
                client.busy();
                return false;
            }
        }
        if (streamOperation(path)) {
            if (!"POST".equals(method)) {
                writeResponse(socket.getOutputStream(), failure(400, "error", "invalid_request"));
                return false;
            }
            try {
                streamPool.execute(client);
                return true;
            } catch (RejectedExecutionException rejected) {
                client.busy();
                return false;
            }
        }
        if (keyboxCheck || longOperation(path)) {
            try {
                longOpPool.execute(client);
                return true;
            } catch (RejectedExecutionException rejected) {
                client.busy();
                return false;
            }
        }
        if (probeOperation(path)) {
            try {
                probePool.execute(client);
                return true;
            } catch (RejectedExecutionException rejected) {
                client.busy();
                return false;
            }
        }
        respond(client);
        return false;
    }

    private void respond(Client client) throws IOException {
        if ("/input/raw".equals(client.path)) {
            router.input(client.socket);
            return;
        }
        if ("/stream/raw".equals(client.path)) {
            router.stream(client.socket, client.body);
            return;
        }
        Response response;
        try {
            int rootBudgetMs = client.rootDeadline == 0 ? RootHelper.DEFAULT_EXEC_TIMEOUT_MS
                    : (int) TimeUnit.NANOSECONDS.toMillis(client.rootDeadline - System.nanoTime());
            response = rootBudgetMs < RootHelper.MIN_TIMEOUT_MS
                    ? failure(504, "errorCode", "rootd_command_timeout")
                    : router.dispatch(client.method, client.path, client.body, rootBudgetMs);
        } catch (JsonRequest.InvalidRequest invalid) {
            response = failure(400, "error", "invalid_request");
        }
        try {
            writeResponse(client.socket.getOutputStream(), response);
        } finally {
            if ("/proxy/export".equals(client.path)
                    || "/proxy/agent-bootstrap".equals(client.path)) response.body.clear();
        }
    }

    private static Response failure(int status, String key, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put(key, code);
        return new Response(status, body);
    }

    private static int parseContentLength(String value) throws HttpFailure {
        if (value.isEmpty() || value.length() > 10) throw new HttpFailure();
        long result = 0;
        for (int index = 0; index < value.length(); index++) {
            char item = value.charAt(index);
            if (item < '0' || item > '9') throw new HttpFailure();
            result = result * 10 + item - '0';
            if (result > Integer.MAX_VALUE) throw new HttpFailure();
        }
        return (int) result;
    }

    private static String readHttpLine(InputStream input, int maximum) throws IOException, HttpFailure {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(Math.min(maximum, 256));
        while (true) {
            int value = input.read();
            if (value < 0) {
                if (bytes.size() == 0) return null;
                throw new HttpFailure();
            }
            if (value == '\r') {
                if (input.read() != '\n') throw new HttpFailure();
                return new String(bytes.toByteArray(), StandardCharsets.US_ASCII);
            }
            if (bytes.size() == maximum || value >= 0x7f
                    || (value < 0x20 && value != '\t')) throw new HttpFailure();
            bytes.write(value);
        }
    }

    private static final class DeadlineInputStream extends FilterInputStream {
        final Socket socket;
        long deadline;

        DeadlineInputStream(Socket socket, long deadline) throws IOException {
            super(socket.getInputStream());
            this.socket = socket;
            this.deadline = deadline;
        }

        long checkDeadline() throws SocketTimeoutException {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) throw new SocketTimeoutException();
            return remaining;
        }

        private void beforeRead() throws IOException {
            socket.setSoTimeout((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(checkDeadline())));
        }

        @Override public int read() throws IOException {
            beforeRead();
            return in.read();
        }

        @Override public int read(byte[] bytes, int offset, int length) throws IOException {
            beforeRead();
            return in.read(bytes, offset, length);
        }
    }

    static void writeResponse(OutputStream output, Response response) throws IOException {
        byte[] bytes = response.bytes != null ? response.bytes
                : new JSONObject(response.body).toString().getBytes(StandardCharsets.UTF_8);
        try {
            String label = response.status == 200 ? "200 OK"
                    : response.status == 202 ? "202 Accepted"
                    : response.status == 401 ? "401 Unauthorized"
                    : response.status == 409 ? "409 Conflict"
                    : response.status == 413 ? "413 Payload Too Large"
                    : response.status == 500 ? "500 Internal Server Error"
                    : response.status == 502 ? "502 Bad Gateway"
                    : response.status == 504 ? "504 Gateway Timeout"
                    : response.status == 503 ? "503 Service Unavailable" : "400 Bad Request";
            output.write(("HTTP/1.1 " + label
                    + "\r\nContent-Type: " + response.contentType
                    + "\r\nContent-Length: " + bytes.length
                    + (response.status == 503 ? "\r\nRetry-After: 1" : "")
                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            output.write(bytes);
            output.flush();
        } finally {
            if (response.bytes == null) Arrays.fill(bytes, (byte) 0);
        }
    }

    private static final class HttpFailure extends Exception { }
}
