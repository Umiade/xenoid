package dev.xenoid.streamer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

final class StreamServer implements AutoCloseable {
    private static final int WORKERS = 12;
    private static final int QUEUE_CAPACITY = 24;
    private static final byte[] PROOF_HEADER_PREFIX =
            "X-Xenoid-Proof: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CRLF = "\r\n".getBytes(StandardCharsets.US_ASCII);

    private final StreamRequest.Token token;
    private final StreamWire.Media media;
    private final StreamHub hub;
    private final ServerSocket listener;
    private final ThreadPoolExecutor workers;
    private volatile boolean stopping;

    StreamServer(int port, StreamRequest.Token token, StreamWire.Media media, StreamHub hub)
            throws IOException {
        this.token = token;
        this.media = media;
        this.hub = hub;
        InetAddress loopback = InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 });
        this.listener = new ServerSocket(port, 32, loopback);
        this.workers = new ThreadPoolExecutor(WORKERS, WORKERS, 30, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(QUEUE_CAPACITY),
                runnable -> {
                    Thread thread = new Thread(runnable, "xenoid-streamer-worker");
                    thread.setDaemon(true);
                    return thread;
                });
        this.workers.allowCoreThreadTimeOut(true);
    }

    int port() {
        return listener.getLocalPort();
    }

    void serve() {
        while (!stopping) {
            Socket socket;
            try {
                socket = listener.accept();
            } catch (IOException error) {
                if (stopping) return;
                continue;
            }
            try {
                workers.execute(() -> handle(socket));
            } catch (RejectedExecutionException full) {
                writeError(socket, 503, "Service Unavailable", "streamer_busy", true, null);
            }
        }
    }

    private void handle(Socket socket) {
        StreamRequest request = null;
        try {
            socket.setTcpNoDelay(true);
            request = StreamRequest.read(socket, token);
            if (request == null) {
                closeQuietly(socket);
                return;
            }
            if (!request.authenticated) {
                writeError(socket, 401, "Unauthorized", "unauthorized", false, null);
                return;
            }
            if (!"GET".equals(request.method)) {
                writeError(socket, 405, "Method Not Allowed", "method_not_allowed",
                        false, proofFor(request, 405));
                return;
            }
            if ("/health".equals(request.path)) {
                if (request.hasQuery() || request.trailingBytes) {
                    writeError(socket, 400, "Bad Request", "invalid_request",
                            false, proofFor(request, 400));
                    return;
                }
                byte[] proof = proofFor(request, 204);
                try {
                    OutputStream out = socket.getOutputStream();
                    out.write("HTTP/1.1 204 No Content\r\n".getBytes(StandardCharsets.US_ASCII));
                    writeProofHeader(out, proof);
                    out.write("Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                } finally {
                    wipe(proof);
                }
                closeQuietly(socket);
                return;
            }
            if ("/screenshot".equals(request.path)) {
                if (request.trailingBytes) {
                    writeError(socket, 400, "Bad Request", "invalid_request",
                            false, proofFor(request, 400));
                    return;
                }
                handleScreenshot(socket, request, request.screenshot());
                return;
            }
            if ("/stream".equals(request.path)) {
                if (request.invalidControl) {
                    writeError(socket, 400, "Bad Request", "invalid_request",
                            false, proofFor(request, 400));
                    return;
                }
                StreamRequest.Video options = request.video();
                if (!hub.serve(socket, request, options, proofFor(request, 200))) {
                    writeError(socket, 503, "Service Unavailable", "stream_busy",
                            true, proofFor(request, 503));
                }
                return;
            }
            writeError(socket, 404, "Not Found", "not_found", false, proofFor(request, 404));
        } catch (StreamRequest.Malformed bad) {
            writeError(socket, 400, "Bad Request", "invalid_request",
                    false, proofFor(request, 400));
        } catch (IOException ignored) {
            closeQuietly(socket);
        }
    }

    private byte[] proofFor(StreamRequest request, int status) {
        if (request == null || !request.authenticated || request.authNonce == null) {
            return null;
        }
        return token.responseProof(request.authNonce, status);
    }

    private void handleScreenshot(Socket socket, StreamRequest request,
                                  StreamRequest.Screenshot options) {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream(64 * 1024);
        OutputStream bounded = new OutputStream() {
            @Override public void write(int value) throws IOException {
                if (encoded.size() + 1 > StreamWire.MAX_PAYLOAD) {
                    throw new IOException("screenshot_too_large");
                }
                encoded.write(value);
            }

            @Override public void write(byte[] bytes, int offset, int length) throws IOException {
                if (length < 0 || encoded.size() + length > StreamWire.MAX_PAYLOAD) {
                    throw new IOException("screenshot_too_large");
                }
                encoded.write(bytes, offset, length);
            }
        };
        try {
            media.screenshot(options, bounded);
            byte[] body = encoded.toByteArray();
            if (body.length == 0 || body.length > StreamWire.MAX_PAYLOAD) {
                writeError(socket, 500, "Internal Server Error", "screenshot_failed",
                        false, proofFor(request, 500));
                return;
            }
            String header = "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: " + (options.jpeg ? "image/jpeg" : "image/png") + "\r\n"
                    + "Content-Length: " + body.length + "\r\n";
            byte[] proof = proofFor(request, 200);
            try {
                OutputStream output = socket.getOutputStream();
                output.write(header.getBytes(StandardCharsets.US_ASCII));
                writeProofHeader(output, proof);
                output.write("Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                output.write(body);
                output.flush();
            } finally {
                wipe(proof);
            }
            closeQuietly(socket);
        } catch (IOException tooLarge) {
            if ("screenshot_too_large".equals(tooLarge.getMessage())) {
                writeError(socket, 413, "Payload Too Large", "screenshot_too_large",
                        false, proofFor(request, 413));
            } else {
                writeError(socket, 500, "Internal Server Error", "screenshot_failed",
                        false, proofFor(request, 500));
            }
        } catch (Exception failed) {
            writeError(socket, 500, "Internal Server Error", "screenshot_failed",
                    false, proofFor(request, 500));
        }
    }

    static void writeProofHeader(OutputStream output, byte[] proof) throws IOException {
        if (proof != null && proof.length > 0) {
            output.write(PROOF_HEADER_PREFIX);
            output.write(proof);
            output.write(CRLF);
        }
    }

    static void wipe(byte[] data) {
        if (data != null) Arrays.fill(data, (byte) 0);
    }

    private static void writeError(Socket socket, int status, String reason, String code,
                                   boolean retryAfter, byte[] proof) {
        try {
            byte[] body = ("{\"ok\":false,\"error\":\"" + code + "\"}\n")
                    .getBytes(StandardCharsets.US_ASCII);
            StringBuilder header = new StringBuilder();
            header.append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n");
            header.append("Content-Type: application/json\r\n");
            if (retryAfter) header.append("Retry-After: 1\r\n");
            header.append("Content-Length: ").append(body.length).append("\r\n");
            OutputStream output = socket.getOutputStream();
            output.write(header.toString().getBytes(StandardCharsets.US_ASCII));
            writeProofHeader(output, proof);
            output.write("Cache-Control: no-store\r\nConnection: close\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            output.write(body);
            output.flush();
        } catch (IOException ignored) {
        } finally {
            wipe(proof);
            closeQuietly(socket);
        }
    }

    private static void closeQuietly(Socket socket) {
        try { socket.close(); } catch (IOException ignored) { }
    }

    @Override public void close() {
        stopping = true;
        hub.close();
        try { listener.close(); } catch (IOException ignored) { }
        workers.shutdownNow();
        token.clear();
    }
}
