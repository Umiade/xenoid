package dev.xenoid.daemon;

import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Process;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/** Persistent authenticated channel to the UID-1000 native input broker. */
final class NativeInputChannel {
    private static final int MAX_RESPONSE_BYTES = 4096;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static String apkPath;
    private static int daemonUid;
    private static LocalSocket socket;
    private static OutputStream output;
    private static InputStream input;
    private static boolean rawActive;

    private NativeInputChannel() { }

    static synchronized void configure(String sourceDir, int uid) {
        if (sourceDir == null || !sourceDir.endsWith(".apk") || uid < 10000) {
            throw new IllegalArgumentException("invalid input bridge identity");
        }
        if (!sourceDir.equals(apkPath) || uid != daemonUid) closeLocked();
        apkPath = sourceDir;
        daemonUid = uid;
    }

    static synchronized Map<String, Object> send(String command) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (rawActive) {
            result.put("ok", false);
            result.put("error", "input_bridge_busy");
            return result;
        }
        try {
            ensureConnected();
            socket.setSoTimeout(nativeTimeoutMs(command));
            output.write((wireCommand(command) + "\n").getBytes(StandardCharsets.US_ASCII));
            output.flush();
            JSONObject parsed = new JSONObject(readLine(input));
            for (Iterator<String> keys = parsed.keys(); keys.hasNext(); ) {
                String key = keys.next();
                result.put(key, parsed.get(key));
            }
            return result;
        } catch (Throwable failure) {
            closeLocked();
            result.clear();
            result.put("ok", false);
            result.put("error", "input_driver_unavailable");
            return result;
        }
    }

    static synchronized void close() {
        closeLocked();
    }

    static void stream(java.net.Socket client) throws IOException {
        synchronized (NativeInputChannel.class) {
            if (rawActive) {
                Map<String, Object> error = new LinkedHashMap<>();
                error.put("ok", false);
                error.put("error", "input_bridge_busy");
                DaemonHttpServer.writeResponse(client.getOutputStream(),
                        new DaemonHttpServer.Response(503, error));
                return;
            }
            rawActive = true;
        }
        try {
            ensureConnected();
            client.setSoTimeout(1000);
            client.getOutputStream().write(("HTTP/1.1 200 OK\r\n"
                    + "Content-Type: application/octet-stream\r\n"
                    + "Cache-Control: no-store\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            client.getOutputStream().flush();
            InputStream clientInput = client.getInputStream();
            OutputStream clientOutput = client.getOutputStream();
            Thread responses = new Thread(() -> {
                try {
                    while (true) {
                        String line;
                        try {
                            line = readLine(input);
                        } catch (java.net.SocketTimeoutException idle) {
                            continue;
                        }
                        clientOutput.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                        clientOutput.flush();
                    }
                } catch (Throwable ignored) {
                    closeQuietly(client);
                }
            }, "xenoid-input-raw-responses");
            responses.setDaemon(true);
            responses.start();
            while (true) {
                String command;
                try {
                    command = readLine(clientInput);
                } catch (java.net.SocketTimeoutException idle) {
                    continue;
                } catch (IOException closed) {
                    break;
                }
                if (!command.matches("(?:tap|swipe|longpress|pinch|key|down|move|up) [0-9 -]+")
                        && !command.matches("text [A-Za-z0-9+/=]+") && !"reload".equals(command)) {
                    clientOutput.write("{\"ok\":false,\"error\":\"invalid_request\"}\n"
                            .getBytes(StandardCharsets.US_ASCII));
                    clientOutput.flush();
                    break;
                }
                socket.setSoTimeout(nativeTimeoutMs(command));
                output.write((command + "\n").getBytes(StandardCharsets.US_ASCII));
                output.flush();
            }
        } finally {
            closeQuietly(client);
            synchronized (NativeInputChannel.class) {
                closeLocked();
                rawActive = false;
            }
        }
    }

    private static void closeQuietly(java.net.Socket socket) {
        if (socket != null) try { socket.close(); } catch (IOException ignored) { }
    }

    private static String wireCommand(String command) {
        if (!command.startsWith("text\n")) return command;
        String text = command.substring(5);
        return "text " + Base64.getEncoder().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private static int nativeTimeoutMs(String command) {
        int durationMs = 0;
        if (command.startsWith("swipe ") || command.startsWith("longpress ")
                || command.startsWith("pinch ")) {
            String[] parts = command.split(" ");
            try {
                durationMs = Integer.parseInt(parts[parts.length - 1]);
            } catch (NumberFormatException ignored) {
                return 2000;
            }
        }
        return Math.min(20000, Math.max(2000, durationMs + 2000));
    }

    private static void ensureConnected() throws IOException {
        if (socket != null && socket.isConnected()) return;
        closeLocked();
        if (apkPath == null || daemonUid != Process.myUid()) throw new IOException("input_bridge_unconfigured");
        byte[] random = new byte[16];
        RANDOM.nextBytes(random);
        StringBuilder name = new StringBuilder("xenoid-input-");
        for (byte value : random) name.append(String.format("%02x", value & 255));
        String command = UiHierarchyInspector.appProcessCommand(apkPath,
                InputBridgeMain.class.getName(), name.toString(), Integer.toString(daemonUid));
        Map<String, Object> launched = RootHelper.exec(
                "umask 077; d=/data/system/.core; mkdir -p \"$d\"; chmod 700 \"$d\"; "
                        + "[ ! -L \"$d/input-bridge.log\" ]; (" + command + ") "
                        + "</dev/null >>\"$d/input-bridge.log\" 2>&1 &",
                5000, null);
        if (!Boolean.TRUE.equals(launched.get("ok"))) throw new IOException("input_bridge_start_failed");
        long deadline = System.nanoTime() + 3_000_000_000L;
        while (System.nanoTime() < deadline) {
            LocalSocket candidate = new LocalSocket();
            try {
                candidate.connect(new LocalSocketAddress(name.toString(), LocalSocketAddress.Namespace.ABSTRACT));
                if (candidate.getPeerCredentials().getUid() != Process.SYSTEM_UID) {
                    candidate.close();
                    throw new IOException("input_bridge_peer_rejected");
                }
                candidate.setSoTimeout(5000);
                socket = candidate;
                output = socket.getOutputStream();
                input = socket.getInputStream();
                return;
            } catch (IOException notReady) {
                candidate.close();
                try {
                    Thread.sleep(10L);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw notReady;
                }
            }
        }
        throw new IOException("input_bridge_timeout");
    }

    private static String readLine(InputStream source) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
        while (bytes.size() <= MAX_RESPONSE_BYTES) {
            int value = source.read();
            if (value < 0) throw new IOException("input_channel_closed");
            if (value == '\n') {
                if (bytes.size() == 0) throw new IOException("input_channel_invalid");
                return bytes.toString("UTF-8");
            }
            bytes.write(value);
        }
        throw new IOException("input_channel_too_large");
    }

    private static void closeLocked() {
        if (socket != null) try { socket.close(); } catch (IOException ignored) { }
        socket = null;
        output = null;
        input = null;
    }
}
