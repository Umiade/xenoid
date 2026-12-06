package dev.xenoid.daemon;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Process;
import android.system.Os;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** UID-1000 broker between the app-private daemon and the native input service. */
public final class InputBridgeMain {
    private static final int MAX_LINE = 4096;
    private static final String SOCKET_PREFIX = "xenoid-input-";

    private InputBridgeMain() { }

    public static void main(String[] args) {
        int status = 1;
        try {
            if (args.length != 2 || !args[0].matches(SOCKET_PREFIX + "[0-9a-f]{32}")) return;
            int daemonUid = Integer.parseInt(args[1]);
            if (daemonUid < 10000) return;
            if (Os.getuid() == Process.ROOT_UID) {
                Os.setgid(Process.SYSTEM_UID);
                Os.setuid(Process.SYSTEM_UID);
            }
            if (Os.getuid() != Process.SYSTEM_UID) return;
            status = serve(args[0], daemonUid);
        } catch (Throwable failure) {
            System.err.println(failure.getClass().getSimpleName() + ": " + failure.getMessage());
        } finally {
            if (status != 0) System.exit(status);
        }
    }

    private static int serve(String name, int daemonUid) throws Exception {
        try (LocalServerSocket listener = new LocalServerSocket(name)) {
            Thread watchdog = new Thread(() -> {
                try {
                    Thread.sleep(15000L);
                    listener.close();
                } catch (Throwable ignored) { }
            }, "xenoid-input-bridge-watchdog");
            watchdog.setDaemon(true);
            watchdog.start();
            LocalSocket daemon;
            try {
                daemon = listener.accept();
            } finally {
                watchdog.interrupt();
            }
            try (LocalSocket client = daemon;
                    LocalSocket nativeDriver = new LocalSocket()) {
                if (client.getPeerCredentials().getUid() != daemonUid) return 1;
                nativeDriver.connect(new LocalSocketAddress(
                        "/dev/socket/.inputd", LocalSocketAddress.Namespace.FILESYSTEM));
                nativeDriver.setSoTimeout(2000);
                InputStream commands = client.getInputStream();
                OutputStream responses = client.getOutputStream();
                InputStream nativeInput = nativeDriver.getInputStream();
                OutputStream nativeOutput = nativeDriver.getOutputStream();
                while (true) {
                    String command;
                    try {
                        command = readLine(commands);
                    } catch (IOException closed) {
                        return 0;
                    }
                    String response;
                    if (command.startsWith("text ")) {
                        response = text(command.substring(5));
                    } else if (validNativeCommand(command)) {
                        nativeDriver.setSoTimeout(nativeTimeoutMs(command));
                        nativeOutput.write((command + "\n").getBytes(StandardCharsets.US_ASCII));
                        nativeOutput.flush();
                        response = readLine(nativeInput);
                    } else {
                        response = "{\"ok\":false,\"error\":\"invalid_request\"}";
                    }
                    responses.write((response + "\n").getBytes(StandardCharsets.UTF_8));
                    responses.flush();
                }
            }
        }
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

    private static boolean validNativeCommand(String command) {
        return "reload".equals(command)
                || command.matches("(?:tap|swipe|longpress|pinch|key|down|move|up) [0-9 -]+");
    }

    private static String text(String encoded) {
        try {
            if (encoded.isEmpty() || encoded.length() > 3000) throw new IllegalArgumentException();
            String value = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
            return new org.json.JSONObject(InputInjector.text(value)).toString();
        } catch (Throwable failure) {
            return "{\"ok\":false,\"error\":\"invalid_request\"}";
        }
    }

    private static String readLine(InputStream input) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
        while (bytes.size() <= MAX_LINE) {
            int value = input.read();
            if (value < 0) throw new IOException("input_channel_closed");
            if (value == '\n') {
                if (bytes.size() == 0) throw new IOException("input_channel_invalid");
                return bytes.toString("UTF-8");
            }
            bytes.write(value);
        }
        throw new IOException("input_channel_too_large");
    }
}
