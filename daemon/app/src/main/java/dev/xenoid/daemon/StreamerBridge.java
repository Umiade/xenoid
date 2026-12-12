package dev.xenoid.daemon;

import android.os.Process;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Owns the guest streamer and exposes only its two media paths on the authenticated daemon. */
final class StreamerBridge implements Closeable {
    private static final int PORT = 18768;
    private static final int LAUNCH_MS = 5000;
    private static final int ROOTD_MS = 2200;
    private static final int PROBE_MS = 250;
    private static final int RESPONSE_MS = 4000;
    private static final int STREAM_IDLE_MS = 5000;
    private static final int CONTROL_POLL_MS = 250;
    private static final long WRITE_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(2);
    private static final long IDR_INTERVAL_NS = TimeUnit.MILLISECONDS.toNanos(250);
    private static final int MAX_HEADER_BYTES = 8192;
    private static final int MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024;
    private static final int COPY_BYTES = 32 * 1024;
    private static final String OCTET_STREAM = "application/octet-stream";
    private static final Pattern STATUS_LINE = Pattern.compile("HTTP/1\\.[01] [1-5][0-9]{2}(?: [ -~]*)?");
    private static final Pattern HEADER_NAME = Pattern.compile("[A-Za-z0-9!#$%&'*+.^_`|~-]+");
    private static final byte[] STREAM_RESPONSE = ascii("HTTP/1.1 200 OK\r\nContent-Type: "
            + OCTET_STREAM + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
    private static final byte[] HEX = ascii("0123456789abcdef");

    interface Launcher {
        void start(String id, byte[] token) throws IOException;
        void stop(String id);
    }

    private final Object lock = new Object();
    private final Set<Socket> sockets = new HashSet<>();
    private final ExecutorService lifecycle = Executors.newSingleThreadExecutor(work -> {
        Thread thread = new Thread(work, "xenoid-streamer-lifecycle");
        thread.setDaemon(true);
        return thread;
    });
    private final InetSocketAddress address;
    private final Launcher launcher;
    private final SecureRandom random = new SecureRandom();
    private Launch current;
    private boolean closed;

    StreamerBridge(File noBackupDirectory) {
        this(new InetSocketAddress("127.0.0.1", PORT), new RootLauncher(noBackupDirectory));
    }

    StreamerBridge(InetSocketAddress address, Launcher launcher) {
        this.address = address;
        this.launcher = launcher;
    }

    /** Called after daemon admission. Bytes sent after the 200 header may request an IDR ('I'). */
    void stream(Socket client, String body) throws IOException {
        boolean committed = false;
        try {
            track(client);
            String target = streamTarget(body);
            try (Exchange upstream = open(target)) {
                if (upstream.status != 200) {
                    DaemonHttpServer.Response error = upstreamFailure(upstream, "stream_request_failed");
                    committed = true;
                    DaemonHttpServer.writeResponse(client.getOutputStream(), error);
                    return;
                }
                if (!OCTET_STREAM.equals(upstream.contentType) || upstream.length != -1) {
                    throw invalidResponse();
                }
                upstream.deadlineInput.deadline = 0;
                upstream.socket.setSoTimeout(STREAM_IDLE_MS);
                client.setTcpNoDelay(true);
                client.setSoTimeout(CONTROL_POLL_MS);
                StreamRelay relay = new StreamRelay(client, upstream);
                committed = true;
                relay.run();
            }
        } catch (JsonRequest.InvalidRequest invalid) {
            DaemonHttpServer.writeResponse(client.getOutputStream(), failure(400, "invalid_request"));
        } catch (IOException failed) {
            if (!committed) DaemonHttpServer.writeResponse(client.getOutputStream(), failure(failed));
        } finally {
            release(client);
        }
    }

    DaemonHttpServer.Response screenshot(String body) {
        try {
            if (body == null || body.length() > 256) throw new JsonRequest.InvalidRequest();
            JsonRequest request = new JsonRequest(body).requireKeys("maxSize", "format", "quality");
            int maxSize = request.requireInt("maxSize");
            String format = request.requireNonEmptyString("format");
            int quality = request.requireInt("quality");
            if (maxSize < 64 || maxSize > 4096 || quality < 1 || quality > 100
                    || !("png".equals(format) || "jpeg".equals(format))) {
                throw new JsonRequest.InvalidRequest();
            }
            String target = "/screenshot?maxSize=" + maxSize + "&format=" + format + "&quality=" + quality;
            try (Exchange upstream = open(target)) {
                if (upstream.status != 200) return upstreamFailure(upstream, "screenshot_failed");
                if (!("image/" + format).equals(upstream.contentType) || upstream.length <= 0) {
                    throw invalidResponse();
                }
                if (upstream.length > MAX_SCREENSHOT_BYTES) return failure(413, "screenshot_too_large");
                byte[] image = new byte[upstream.length];
                for (int offset = 0; offset < image.length; ) {
                    int count = upstream.input.read(image, offset, image.length - offset);
                    if (count < 0) throw invalidResponse();
                    offset += count;
                }
                return new DaemonHttpServer.Response(upstream.status, upstream.contentType, image);
            }
        } catch (JsonRequest.InvalidRequest invalid) {
            return failure(400, "invalid_request");
        } catch (IOException failed) {
            return failure(failed);
        }
    }

    private static String streamTarget(String body) {
        if (body == null || body.length() > 512) throw new JsonRequest.InvalidRequest();
        Map<String, Object> object = JsonRequest.parseObject(body, false);
        Object value = object.get("query");
        if (object.size() != 1 || !(value instanceof String)) throw new JsonRequest.InvalidRequest();
        String query = (String) value;
        if (query.isEmpty()) return "/stream";
        if (query.length() > 128) throw new JsonRequest.InvalidRequest();
        Set<String> seen = new HashSet<>();
        for (String field : query.split("&", -1)) {
            int separator = field.indexOf('=');
            if (separator <= 0) throw new JsonRequest.InvalidRequest();
            String key = field.substring(0, separator);
            if (!seen.add(key)) throw new JsonRequest.InvalidRequest();
            int minimum;
            int maximum;
            switch (key) {
                case "maxSize": minimum = 240; maximum = 2160; break;
                case "fps": minimum = 1; maximum = 60; break;
                case "bitrate": minimum = 250000; maximum = 20000000; break;
                case "audio": minimum = 0; maximum = 1; break;
                default: throw new JsonRequest.InvalidRequest();
            }
            try {
                int parsed = decimal(field.substring(separator + 1), maximum);
                if (parsed < minimum) throw new JsonRequest.InvalidRequest();
            } catch (IOException invalid) {
                throw new JsonRequest.InvalidRequest();
            }
        }
        return "/stream?" + query;
    }

    private static int decimal(String text, int maximum) throws IOException {
        if (text.isEmpty() || text.length() > 10 || (text.length() > 1 && text.charAt(0) == '0')) {
            throw invalidResponse();
        }
        long value = 0;
        for (int index = 0; index < text.length(); index++) {
            int digit = text.charAt(index) - '0';
            if (digit < 0 || digit > 9) throw invalidResponse();
            value = value * 10 + digit;
            if (value > maximum) throw invalidResponse();
        }
        return (int) value;
    }

    private Exchange open(String target) throws IOException {
        Launch launch = ready(null);
        try {
            return exchange(launch, target, deadline(RESPONSE_MS));
        } catch (ConnectException exited) {
            // Only a refused connect proves the previously ready listener has gone away.
            return exchange(ready(launch), target, deadline(RESPONSE_MS));
        }
    }

    private Launch ready(Launch exited) throws IOException {
        Launch launch;
        synchronized (lock) {
            if (closed) throw unavailable();
            if (current == null || current == exited) {
                Launch previous = current;
                launch = new Launch();
                current = launch;
                lifecycle.execute(() -> {
                    if (previous != null) previous.dispose();
                    launch.ready.run();
                });
            } else {
                launch = current;
            }
        }
        try {
            launch.ready.get(LAUNCH_MS + ROOTD_MS, TimeUnit.MILLISECONDS);
            return launch;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw unavailable();
        } catch (ExecutionException | TimeoutException failed) {
            throw unavailable();
        }
    }

    private final class Launch {
        final String id = UUID.randomUUID().toString().replace("-", "");
        final FutureTask<Void> ready = new FutureTask<>(this::start);
        private byte[] key;
        private boolean startIssued;

        private Void start() throws IOException, InterruptedException {
            long end = deadline(LAUNCH_MS);
            boolean healthy = false;
            try {
                byte[] token = randomHex();
                try {
                    synchronized (lock) { if (closed) throw unavailable(); }
                    synchronized (this) { key = sha256(token); }
                    startIssued = true;
                    launcher.start(id, token);
                } finally {
                    Arrays.fill(token, (byte) 0);
                }
                while (System.nanoTime() < end) {
                    synchronized (lock) { if (closed) throw unavailable(); }
                    try (Exchange probe = exchange(this, "/health", Math.min(end, deadline(PROBE_MS)))) {
                        if (probe.status == 204 && probe.length <= 0) {
                            healthy = true;
                            return null;
                        }
                    } catch (IOException waitingForListener) {
                        // app_process initializes ART before it can bind the loopback listener.
                    }
                    Thread.sleep(Math.min(50L, remainingMs(end)));
                }
                throw unavailable();
            } finally {
                if (!healthy) {
                    dispose();
                    synchronized (lock) { if (current == this) current = null; }
                }
            }
        }

        private synchronized byte[] sign(String message) throws IOException {
            if (key == null) throw unavailable();
            try {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(key, "HmacSHA256"));
                return hex(mac.doFinal(ascii(message)));
            } catch (GeneralSecurityException impossible) {
                throw new IllegalStateException(impossible);
            }
        }

        // Launch and dispose are serialized on the lifecycle executor, never on Android's main thread.
        private void dispose() {
            synchronized (this) {
                if (key != null) Arrays.fill(key, (byte) 0);
                key = null;
            }
            if (startIssued) {
                startIssued = false;
                launcher.stop(id);
            }
        }
    }

    private Exchange exchange(Launch launch, String target, long end) throws IOException {
        byte[] nonceBytes = randomHex();
        String nonce = new String(nonceBytes, StandardCharsets.US_ASCII);
        byte[] credential = launch.sign("request\n" + nonce + "\nGET\n" + target);
        Socket socket = new Socket();
        boolean transferred = false;
        try {
            track(socket);
            socket.connect(address, Math.min(1000, remainingMs(end)));
            socket.setTcpNoDelay(true);
            OutputStream output = socket.getOutputStream();
            output.write(ascii("GET " + target + " HTTP/1.1\r\nHost: 127.0.0.1:" + address.getPort()
                    + "\r\nConnection: close\r\nX-Xenoid-Nonce: " + nonce + "\r\nX-Xenoid-Token: "));
            output.write(credential);
            output.write(ascii("\r\n\r\n"));
            DeadlineInput timed = new DeadlineInput(socket, end);
            InputStream input = new BufferedInputStream(timed);
            Exchange response = new Exchange(socket, timed, input);
            byte[] expected = launch.sign("response\n" + nonce + "\n" + response.status);
            try {
                if (response.proof == null || !MessageDigest.isEqual(expected, ascii(response.proof))) {
                    throw invalidResponse();
                }
            } finally {
                Arrays.fill(expected, (byte) 0);
            }
            transferred = true;
            return response;
        } finally {
            Arrays.fill(credential, (byte) 0);
            if (!transferred) release(socket);
        }
    }

    private final class Exchange implements Closeable {
        final Socket socket;
        final DeadlineInput deadlineInput;
        final InputStream input;
        final int status;
        int length = -1;
        String contentType;
        String proof;

        Exchange(Socket socket, DeadlineInput timed, InputStream input) throws IOException {
            this.socket = socket;
            this.deadlineInput = timed;
            this.input = input;
            byte[] line = new byte[MAX_HEADER_BYTES];
            String statusLine = readLine(input, line, MAX_HEADER_BYTES - 2);
            if (!STATUS_LINE.matcher(statusLine).matches()) throw invalidResponse();
            status = decimal(statusLine.substring(9, 12), 599);
            int budget = MAX_HEADER_BYTES - statusLine.length() - 2;
            while (true) {
                String header = readLine(input, line, budget - 2);
                budget -= header.length() + 2;
                if (header.isEmpty()) break;
                int separator = header.indexOf(':');
                if (separator <= 0 || !HEADER_NAME.matcher(header.substring(0, separator)).matches()) {
                    throw invalidResponse();
                }
                String value = header.substring(separator + 1).trim();
                switch (header.substring(0, separator).toLowerCase(Locale.ROOT)) {
                    case "content-length":
                        if (length != -1) throw invalidResponse();
                        length = decimal(value, Integer.MAX_VALUE);
                        break;
                    case "content-type":
                        if (contentType != null) throw invalidResponse();
                        contentType = value;
                        break;
                    case "x-xenoid-proof":
                        if (proof != null || value.length() != 64) throw invalidResponse();
                        proof = value;
                        break;
                    case "transfer-encoding":
                    case "content-encoding":
                        throw invalidResponse();
                    default:
                        break;
                }
            }
            remainingMs(timed.deadline);
        }

        @Override public void close() { release(socket); }
    }

    private static String readLine(InputStream input, byte[] line, int limit) throws IOException {
        if (limit < 0) throw invalidResponse();
        int count = 0;
        for (int value = input.read(); ; value = input.read()) {
            if (value == '\r') {
                if (input.read() != '\n') throw invalidResponse();
                return new String(line, 0, count, StandardCharsets.US_ASCII);
            }
            if (count == limit || (value < 0x20 && value != '\t') || value > 0x7e) {
                throw invalidResponse();
            }
            line[count++] = (byte) value;
        }
    }

    private static final class DeadlineInput extends FilterInputStream {
        private final Socket socket;
        long deadline;

        DeadlineInput(Socket socket, long deadline) throws IOException {
            super(socket.getInputStream());
            this.socket = socket;
            this.deadline = deadline;
        }

        @Override public int read(byte[] bytes, int offset, int length) throws IOException {
            if (deadline != 0) socket.setSoTimeout(remainingMs(deadline));
            return in.read(bytes, offset, length);
        }
    }

    private static final class StreamRelay {
        private final Socket client;
        private final Exchange upstream;
        private volatile long writeDeadline;

        StreamRelay(Socket client, Exchange upstream) {
            this.client = client;
            this.upstream = upstream;
        }

        void run() throws IOException {
            Thread control = new Thread(this::readControl, "xenoid-streamer-control");
            control.setDaemon(true);
            OutputStream output = client.getOutputStream();
            control.start();
            try {
                writeDeadline = System.nanoTime() + WRITE_TIMEOUT_NS;
                write(output, STREAM_RESPONSE, STREAM_RESPONSE.length);
                writeDeadline = 0;
                byte[] chunk = new byte[COPY_BYTES];
                byte[] header = new byte[20];
                while (true) {
                    writeDeadline = System.nanoTime() + WRITE_TIMEOUT_NS;
                    if (!readFrameHeader(header)) break;
                    int length = (header[16] & 255) << 24 | (header[17] & 255) << 16
                            | (header[18] & 255) << 8 | header[19] & 255;
                    if (header[0] != 'X' || header[1] != 'N' || header[2] != 'D' || header[3] != 'S'
                            || header[4] < 1 || header[4] > 6 || header[6] != 0 || header[7] != 0
                            || header[8] < 0 || length < 0 || length > 4 * 1024 * 1024) {
                        throw invalidResponse();
                    }
                    // One absolute budget for a complete frame, not a fresh budget per chunk.
                    write(output, header, header.length);
                    while (length > 0) {
                        int count = upstream.input.read(chunk, 0, Math.min(length, chunk.length));
                        if (count < 0) throw invalidResponse();
                        write(output, chunk, count);
                        length -= count;
                    }
                    writeDeadline = 0;
                }
            } finally {
                closeQuietly(client);
                closeQuietly(upstream.socket);
            }
        }

        private boolean readFrameHeader(byte[] header) throws IOException {
            for (int offset = 0; offset < header.length; ) {
                int count = upstream.input.read(header, offset, header.length - offset);
                if (count < 0) {
                    if (offset == 0) return false;
                    throw invalidResponse();
                }
                offset += count;
            }
            return true;
        }

        private void write(OutputStream output, byte[] bytes, int count) throws IOException {
            output.write(bytes, 0, count);
        }

        private void readControl() {
            try {
                InputStream input = client.getInputStream();
                OutputStream output = upstream.socket.getOutputStream();
                byte[] bytes = new byte[64];
                long nextIdr = System.nanoTime();
                while (!client.isClosed()) {
                    long now = System.nanoTime();
                    long end = writeDeadline;
                    if (end != 0 && end - now <= 0) return;
                    int count;
                    try {
                        count = input.read(bytes);
                    } catch (SocketTimeoutException idle) {
                        continue;
                    }
                    if (count < 0) return;
                    for (int index = 0; index < count; index++) if (bytes[index] != 'I') return;
                    if (now - nextIdr >= 0) {
                        output.write('I');
                        nextIdr = now + IDR_INTERVAL_NS;
                    }
                }
            } catch (IOException disconnected) {
                // The other half observes the socket closure rather than stalling in a read/write.
            } finally {
                closeQuietly(client);
                closeQuietly(upstream.socket);
            }
        }
    }

    private void track(Socket socket) throws IOException {
        synchronized (lock) {
            if (closed) throw unavailable();
            sockets.add(socket);
        }
    }

    private void release(Socket socket) {
        closeQuietly(socket);
        synchronized (lock) { sockets.remove(socket); }
    }

    @Override public void close() {
        synchronized (lock) {
            if (closed) return;
            closed = true;
            for (Socket socket : sockets) closeQuietly(socket);
            sockets.clear();
            if (current != null) lifecycle.execute(current::dispose);
            current = null;
            lifecycle.shutdown();
        }
    }

    private static void closeQuietly(Socket socket) {
        try { socket.close(); } catch (IOException ignored) { }
    }

    private static DaemonHttpServer.Response upstreamFailure(Exchange upstream, String code) throws IOException {
        if (upstream.status < 400 || upstream.length < 0 || upstream.length > 4096
                || !"application/json".equals(upstream.contentType)) throw invalidResponse();
        if (upstream.status == 400) code = "invalid_request";
        if (upstream.status == 413) code = "screenshot_too_large";
        if (upstream.status == 503) code = "streamer_busy";
        return failure(upstream.status, code);
    }

    private static DaemonHttpServer.Response failure(IOException error) {
        if (error instanceof Failure) return failure(((Failure) error).status, error.getMessage());
        if (error instanceof SocketTimeoutException) return failure(504, "streamer_timeout");
        return failure(503, "streamer_unavailable");
    }

    private static DaemonHttpServer.Response failure(int status, String code) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("ok", false);
        body.put("error", code);
        return new DaemonHttpServer.Response(status, body);
    }

    private static final class Failure extends IOException {
        final int status;
        Failure(int status, String code) { super(code); this.status = status; }
    }

    private static Failure unavailable() { return new Failure(503, "streamer_unavailable"); }
    private static Failure invalidResponse() { return new Failure(502, "streamer_response_invalid"); }

    private static long deadline(int milliseconds) {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(milliseconds);
    }

    private static int remainingMs(long deadline) throws SocketTimeoutException {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) throw new SocketTimeoutException();
        return (int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining));
    }

    private byte[] randomHex() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        try {
            return hex(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static byte[] hex(byte[] bytes) {
        byte[] encoded = new byte[bytes.length * 2];
        for (int index = 0; index < bytes.length; index++) {
            int value = bytes[index] & 0xff;
            encoded[2 * index] = HEX[value >>> 4];
            encoded[2 * index + 1] = HEX[value & 0x0f];
        }
        return encoded;
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (GeneralSecurityException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static byte[] ascii(String value) { return value.getBytes(StandardCharsets.US_ASCII); }

    private static final class RootLauncher implements Launcher {
        private static final String CLASS_PATH = "/system/framework/xenoid-streamer.jar";
        private static final String MAIN = "dev.xenoid.streamer.StreamerMain";
        private static final String RUNTIME = "/data/system/.core/streamer";
        // Cross-service launches serialize against teardown. The record is private and identifies
        // a process by boot ID and start time as well as PID; it never stores the credential.
        // Android mksh sets FD_CLOEXEC on `exec 9>` redirects, so hold FD 9 via a subshell redirect.
        private static final String DIR_CHECK = "[ -d \"$d\" ]; [ ! -L \"$d\" ];"
                + "[ \"$(readlink -f \"$d\")\" = \"$d\" ]; [ \"$(stat -c %u:%a \"$d\")\" = 0:700 ];";
        private static final String LOCK = "flock -x 9;"
                + "boot=$(cat /proc/sys/kernel/random/boot_id); [ -n \"$boot\" ];"
                + "birth() { s=$(cat \"/proc/$1/stat\" 2>/dev/null) || return 1;"
                + "s=${s##*) }; set -- $s; case \"${1:-}\" in Z|X|x|'') return 1;; esac;"
                + "case \"${20:-}\" in ''|*[!0-9]*) return 1;; esac; printf %s \"${20}\"; };"
                + "stop() { [ -f \"$d/process\" ] || return 0;"
                + "read -r owner b pid born <\"$d/process\";"
                + "[ -z \"$1\" ] || [ \"$owner\" = \"$1\" ] || return 0;"
                + "case \"$owner\" in ''|*[!0-9a-f]*) return 1;; esac;"
                + "case \"$pid\" in ''|*[!0-9]*) return 1;; esac;"
                + "[ \"$pid\" -gt 1 ]; [ -n \"$born\" ];"
                + "if [ \"$b\" = \"$boot\" ] && [ \"$(birth \"$pid\")\" = \"$born\" ]; then "
                + "kill -TERM \"$pid\" 2>/dev/null || :;"
                + "for i in 1 2 3 4 5 6 7 8 9 10; do "
                + "[ \"$(birth \"$pid\")\" = \"$born\" ] || break; sleep 0.05; done;"
                + "if [ \"$(birth \"$pid\")\" = \"$born\" ]; then kill -KILL \"$pid\" 2>/dev/null || :;"
                + "sleep 0.05; [ \"$(birth \"$pid\")\" != \"$born\" ]; fi; fi;"
                + "rm -f -- \"$d/process\" \"$d/token-$owner\"; };";
        private final File directory;

        RootLauncher(File directory) { this.directory = directory; }

        @Override public void start(String id, byte[] token) throws IOException {
            File source = new File(directory, ".streamer-token-" + id);
            String sourcePath = source.getAbsolutePath();
            String tokenPath = RUNTIME + "/token-" + id;
            FileDescriptor fd = null;
            try {
                fd = Os.open(sourcePath, OsConstants.O_WRONLY | OsConstants.O_CREAT
                        | OsConstants.O_EXCL | OsConstants.O_NOFOLLOW | OsConstants.O_CLOEXEC, 0600);
                Os.fchmod(fd, 0600);
                try (FileOutputStream output = new FileOutputStream(fd)) {
                    output.write(token);
                    output.getFD().sync();
                }
                if (fd != null && fd.valid()) {
                    try { Os.close(fd); } catch (ErrnoException ignored) { }
                }
                fd = null;
                String command = "set -eu; umask 077; d=" + RootHelper.shellQuote(RUNTIME)
                        + "; mkdir -p \"$d\";" + DIR_CHECK + "(" + LOCK
                        + "stop ''; rm -f -- \"$d\"/token-*;"
                        + "source=" + RootHelper.shellQuote(sourcePath) + "; t=" + RootHelper.shellQuote(tokenPath)
                        + "; p=; trap 'r=$?; if [ -n \"$p\" ]; then kill -KILL \"$p\" 2>/dev/null || :; fi;"
                        + "rm -f -- \"$t\" \"$d/process.tmp\"; exit \"$r\"' EXIT;"
                        + "[ -f \"$source\" ]; [ ! -L \"$source\" ]; [ \"$(stat -c %u:%a:%h:%s \"$source\")\" = "
                        + Process.myUid() + ":600:1:" + token.length + " ];"
                        + "cp -- \"$source\" \"$t\"; chmod 600 \"$t\"; chown 1000:1000 \"$t\";"
                        + "(exec 9>&-; " + UiHierarchyInspector.appProcessCommand(CLASS_PATH, MAIN,
                                "--port", Integer.toString(PORT), "--token-file", tokenPath)
                        + ") </dev/null >/dev/null 2>&1 & p=$!; born=$(birth \"$p\");"
                        + "printf '%s %s %s %s\\n' " + RootHelper.shellQuote(id)
                        + " \"$boot\" \"$p\" \"$born\" >\"$d/process.tmp\";"
                        + "mv -f -- \"$d/process.tmp\" \"$d/process\"; trap - EXIT"
                        + ") 9>\"$d/lock\"";
                if (!Boolean.TRUE.equals(RootHelper.exec(command, ROOTD_MS, null).get("ok"))) {
                    throw unavailable();
                }
            } catch (ErrnoException failed) {
                throw unavailable();
            } finally {
                if (fd != null && fd.valid()) {
                    try { Os.close(fd); } catch (ErrnoException ignored) { }
                }
                try { Os.remove(sourcePath); } catch (ErrnoException ignored) { }
            }
        }

        @Override public void stop(String id) {
            String command = "set -eu; umask 077; d=" + RootHelper.shellQuote(RUNTIME)
                    + "; [ -e \"$d\" ] || exit 0; " + DIR_CHECK + "(" + LOCK
                    + "stop " + RootHelper.shellQuote(id)
                    + "; rm -f -- \"$d/token-" + id + "\") 9>\"$d/lock\"";
            RootHelper.exec(command, ROOTD_MS, null);
        }
    }
}
