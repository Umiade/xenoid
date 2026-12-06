package dev.xenoid.daemon;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.Test;

public class StreamerBridgeTest {
    private static final String SCREENSHOT = "{\"maxSize\":720,\"format\":\"jpeg\",\"quality\":75}";
    private static final byte[] JPEG = new byte[]{(byte) 255, (byte) 216, (byte) 255, 1};

    private interface MediaReply { void write(Socket socket, String target, String nonce, FakeGuest guest) throws Exception; }

    private static final class FakeGuest implements StreamerBridge.Launcher, AutoCloseable {
        final ServerSocket listener = new ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"));
        final ExecutorService workers = Executors.newCachedThreadPool();
        final AtomicInteger launches = new AtomicInteger();
        final AtomicInteger stops = new AtomicInteger();
        final CountDownLatch stopped = new CountDownLatch(1);
        final AtomicInteger idrs = new AtomicInteger();
        final List<String> targets = new ArrayList<>();
        volatile byte[] key;
        volatile byte[] original;
        volatile byte[] handedOff;
        volatile MediaReply media;
        volatile Throwable failure;
        volatile String wrongProof;

        FakeGuest() throws IOException {
            media = (socket, target, nonce, guest) -> {
                guest.headers(socket, nonce, 200, "Content-Type: image/jpeg\r\nContent-Length: " + JPEG.length + "\r\n");
                socket.getOutputStream().write(JPEG);
            };
            workers.execute(() -> {
                try {
                    while (!listener.isClosed()) {
                        Socket socket = listener.accept();
                        workers.execute(() -> handle(socket));
                    }
                } catch (IOException closed) { }
            });
        }

        @Override public void start(String id, byte[] token) throws IOException {
            launches.incrementAndGet();
            assertTrue(id.matches("[0-9a-f]{32}"));
            assertTrue(new String(token, StandardCharsets.US_ASCII).matches("[0-9a-f]{32}"));
            original = token.clone();
            handedOff = token;
            try { key = MessageDigest.getInstance("SHA-256").digest(token); }
            catch (Exception impossible) { throw new AssertionError(impossible); }
        }

        @Override public void stop(String id) { stops.incrementAndGet(); stopped.countDown(); }

        void handle(Socket socket) {
            try (Socket peer = socket) {
                peer.setSoTimeout(4000);
                peer.setTcpNoDelay(true);
                InputStream input = peer.getInputStream();
                String request = line(input);
                String target = request.split(" ")[1];
                Map<String, String> headers = new ConcurrentHashMap<>();
                for (String row; !(row = line(input)).isEmpty(); ) {
                    int colon = row.indexOf(':');
                    headers.put(row.substring(0, colon).toLowerCase(), row.substring(colon + 1).trim());
                }
                String nonce = headers.get("x-xenoid-nonce");
                assertTrue(nonce != null && nonce.matches("[0-9a-f]{32}"));
                assertEquals(hmac("request\n" + nonce + "\nGET\n" + target), headers.get("x-xenoid-token"));
                assertNotEquals(new String(original, StandardCharsets.US_ASCII), headers.get("x-xenoid-token"));
                synchronized (targets) { targets.add(target); }
                if ("/health".equals(target)) headers(peer, nonce, 204, "");
                else media.write(peer, target, nonce, this);
            } catch (IOException disconnected) {
            } catch (Throwable unexpected) {
                failure = unexpected;
            }
        }

        void headers(Socket socket, String nonce, int status, String extra) throws Exception {
            String proof = wrongProof == null ? hmac("response\n" + nonce + "\n" + status) : wrongProof;
            byte[] header = ascii("HTTP/1.1 " + status + " Reply\r\nX-Xenoid-Proof: "
                    + proof + "\r\n" + extra + "Connection: close\r\n\r\n");
            for (int offset = 0; offset < header.length; offset += 7) {
                socket.getOutputStream().write(header, offset, Math.min(7, header.length - offset));
            }
        }

        String hmac(String message) throws Exception {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] value = mac.doFinal(ascii(message));
            StringBuilder hex = new StringBuilder();
            for (byte item : value) hex.append(String.format("%02x", item & 255));
            return hex.toString();
        }

        StreamerBridge bridge() { return new StreamerBridge(new InetSocketAddress("127.0.0.1", listener.getLocalPort()), this); }

        @Override public void close() throws Exception {
            listener.close();
            workers.shutdownNow();
            assertNull(failure);
        }
    }

    private static final class Viewer implements AutoCloseable {
        final ServerSocket listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        final Socket browser = new Socket();
        final Socket daemon;
        final ExecutorService worker = Executors.newSingleThreadExecutor();
        final Future<?> task;

        Viewer(StreamerBridge bridge, String body) throws Exception {
            browser.setReceiveBufferSize(4096);
            browser.connect(new InetSocketAddress("127.0.0.1", listener.getLocalPort()));
            browser.setSoTimeout(5000);
            daemon = listener.accept();
            daemon.setSendBufferSize(4096);
            task = worker.submit(() -> {
                try { bridge.stream(daemon, body); }
                catch (IOException failed) { throw new RuntimeException(failed); }
            });
        }

        String header() throws Exception {
            StringBuilder header = new StringBuilder();
            for (String row; !(row = line(browser.getInputStream())).isEmpty(); ) header.append(row).append('\n');
            return header.toString();
        }

        @Override public void close() throws Exception {
            browser.close();
            daemon.close();
            listener.close();
            worker.shutdownNow();
        }
    }

    @Test public void concurrentScreenshotsShareOneAuthenticatedLaunchAndUnmodifiedImage() throws Exception {
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            ExecutorService callers = Executors.newFixedThreadPool(8);
            CountDownLatch start = new CountDownLatch(1);
            List<Future<DaemonHttpServer.Response>> replies = new ArrayList<>();
            try {
                for (int index = 0; index < 8; index++) replies.add(callers.submit(() -> {
                    start.await();
                    return bridge.screenshot(SCREENSHOT);
                }));
                start.countDown();
                for (Future<DaemonHttpServer.Response> future : replies) {
                    DaemonHttpServer.Response reply = future.get(3, TimeUnit.SECONDS);
                    assertEquals(200, reply.status);
                    assertEquals("image/jpeg", reply.contentType);
                    assertArrayEquals(JPEG, reply.bytes);
                }
                assertEquals(1, guest.launches.get());
                assertArrayEquals(new byte[32], guest.handedOff);
            } finally { callers.shutdownNow(); }
            bridge.close();
            assertTrue(guest.stopped.await(1, TimeUnit.SECONDS));
            assertEquals(1, guest.stops.get());
            assertEquals(503, bridge.screenshot(SCREENSHOT).status);
        }
    }

    @Test public void invalidRequestsFailBeforeLaunchingOrOpeningGuestTcp() throws Exception {
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            for (String body : new String[]{"{}", "{\"maxSize\":true,\"format\":\"jpeg\",\"quality\":75}",
                    "{\"maxSize\":720,\"format\":\"jpeg\",\"quality\":0}",
                    "{\"maxSize\":720,\"format\":\"jpeg\",\"quality\":75,\"token\":\"secret\"}"}) {
                assertEquals(400, bridge.screenshot(body).status);
            }
            for (String query : new String[]{"token=123", "maxSize=01", "fps=61", "audio=true", "fps=30&fps=40",
                    "fps=30%0d%0aX=Y", "maxSize=239", "bitrate=20000001", "fps=30&", "fps=30=1"}) {
                try (Viewer viewer = new Viewer(bridge, "{\"query\":\"" + query + "\"}")) {
                    assertTrue(viewer.header().startsWith("HTTP/1.1 400"));
                }
            }
            assertEquals(0, guest.launches.get());
            assertTrue(guest.targets.isEmpty());
        }
    }

    @Test public void screenshotEnforcesLengthContentTypeAndAuthenticatedResponseProof() throws Exception {
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            assertEquals(200, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 200,
                    "Content-Type: image/jpeg\r\nContent-Length: 4194305\r\n");
            assertEquals(413, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 200,
                    "Content-Type: image/png\r\nContent-Length: 4\r\n");
            assertEquals(502, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 200,
                    "Content-Type: image/jpeg\r\nContent-Length: 4\r\nContent-Length: 4\r\n");
            assertEquals(502, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 200,
                    "Content-Type: image/jpeg\r\nTransfer-Encoding: chunked\r\n");
            assertEquals(502, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 200,
                    "Content-Type: image/jpeg\r\nContent-Length: 4\r\n");
            assertEquals(502, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 503,
                    "Content-Type: application/json\r\nContent-Length: 0\r\n");
            assertEquals(503, bridge.screenshot(SCREENSHOT).status);
            guest.media = (socket, target, nonce, server) -> server.headers(socket, nonce, 200,
                    "Content-Type: image/jpeg\r\nContent-Length: 4\r\n");
            guest.wrongProof = "0".repeat(64);
            assertEquals(502, bridge.screenshot(SCREENSHOT).status);
        }
    }

    @Test public void relayPreservesXndsFramesAndIdrAndClosesBothSocketsOnDisconnect() throws Exception {
        byte[] frames = frame(5, ByteBuffer.allocate(12).putInt(720).putInt(1560).putInt(0).array());
        CountDownLatch disconnected = new CountDownLatch(1);
        CountDownLatch idr = new CountDownLatch(1);
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            guest.media = (socket, target, nonce, server) -> {
                assertEquals("/stream?maxSize=720&fps=30&bitrate=1200000&audio=0", target);
                server.headers(socket, nonce, 200, "Content-Type: application/octet-stream\r\n");
                // Independent TCP read boundaries must not change the 20-byte XNDS header or payload.
                for (byte value : frames) socket.getOutputStream().write(value);
                int value = socket.getInputStream().read();
                assertEquals('I', value);
                idr.countDown();
                assertEquals(-1, socket.getInputStream().read());
                disconnected.countDown();
            };
            try (Viewer viewer = new Viewer(bridge, "{\"query\":\"maxSize=720&fps=30&bitrate=1200000&audio=0\"}")) {
                String headers = viewer.header();
                assertTrue(headers.startsWith("HTTP/1.1 200"));
                assertTrue(headers.contains("Content-Type: application/octet-stream"));
                assertFalse(headers.contains("Proof"));
                assertArrayEquals(frames, exact(viewer.browser.getInputStream(), frames.length));
                viewer.browser.getOutputStream().write('I');
                assertTrue(idr.await(1, TimeUnit.SECONDS));
                viewer.browser.close();
                viewer.task.get(1, TimeUnit.SECONDS);
                assertTrue(disconnected.await(1, TimeUnit.SECONDS));
            }
        }
    }

    @Test public void malformedXndsAndUnexpectedControlCloseWithoutForwardingInvalidBytes() throws Exception {
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            guest.media = (socket, target, nonce, server) -> {
                server.headers(socket, nonce, 200, "Content-Type: application/octet-stream\r\n");
                socket.getOutputStream().write(ByteBuffer.allocate(20).putInt(0x584e4453).put((byte) 2)
                        .put((byte) 0).putShort((short) 0).putLong(1).putInt(4 * 1024 * 1024 + 1).array());
            };
            try (Viewer viewer = new Viewer(bridge, "{\"query\":\"\"}")) {
                assertTrue(viewer.header().startsWith("HTTP/1.1 200"));
                assertEquals(-1, viewer.browser.getInputStream().read());
                viewer.task.get(1, TimeUnit.SECONDS);
            }
            CountDownLatch closed = new CountDownLatch(1);
            guest.media = (socket, target, nonce, server) -> {
                server.headers(socket, nonce, 200, "Content-Type: application/octet-stream\r\n");
                assertEquals(-1, socket.getInputStream().read());
                closed.countDown();
            };
            try (Viewer viewer = new Viewer(bridge, "{\"query\":\"\"}")) {
                assertTrue(viewer.header().startsWith("HTTP/1.1 200"));
                viewer.browser.getOutputStream().write('X');
                assertEquals(-1, viewer.browser.getInputStream().read());
                assertTrue(closed.await(1, TimeUnit.SECONDS));
            }
        }
    }

    @Test public void stalledConsumerAppliesBackpressureAndCannotPinAStreamWorker() throws Exception {
        CountDownLatch producerClosed = new CountDownLatch(1);
        AtomicInteger written = new AtomicInteger();
        byte[] packet = frame(2, new byte[64 * 1024]);
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            guest.media = (socket, target, nonce, server) -> {
                socket.setSendBufferSize(4096);
                server.headers(socket, nonce, 200, "Content-Type: application/octet-stream\r\n");
                try {
                    for (int index = 0; index < 64; index++) {
                        socket.getOutputStream().write(packet);
                        written.incrementAndGet();
                    }
                } catch (IOException closed) { producerClosed.countDown(); }
            };
            try (Viewer viewer = new Viewer(bridge, "{\"query\":\"\"}")) {
                assertTrue(viewer.header().startsWith("HTTP/1.1 200"));
                viewer.task.get(5, TimeUnit.SECONDS);
                assertTrue(producerClosed.await(1, TimeUnit.SECONDS));
                assertTrue("relay consumed frames without backpressure", written.get() < 32);
            }
        }
    }

    @Test public void closeCancelsBlockedUpstreamReadsWithoutWaitingForIdleTimeout() throws Exception {
        CountDownLatch peerClosed = new CountDownLatch(1);
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            guest.media = (socket, target, nonce, server) -> {
                server.headers(socket, nonce, 200, "Content-Type: application/octet-stream\r\n");
                assertEquals(-1, socket.getInputStream().read());
                peerClosed.countDown();
            };
            try (Viewer viewer = new Viewer(bridge, "{\"query\":\"\"}")) {
                assertTrue(viewer.header().startsWith("HTTP/1.1 200"));
                bridge.close();
                viewer.task.get(1, TimeUnit.SECONDS);
                assertTrue(peerClosed.await(1, TimeUnit.SECONDS));
                assertTrue(guest.stopped.await(1, TimeUnit.SECONDS));
            }
        }
    }
    @Test public void unauthenticatedHealthCannotAdmitTheGuestAndPollingIsBounded() throws Exception {
        try (FakeGuest guest = new FakeGuest(); StreamerBridge bridge = guest.bridge()) {
            guest.wrongProof = String.join("", java.util.Collections.nCopies(64, "0"));
            long start = System.nanoTime();
            assertEquals(503, bridge.screenshot(SCREENSHOT).status);
            assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(8));
            assertEquals(1, guest.launches.get());
            assertTrue(guest.stopped.await(1, TimeUnit.SECONDS));
            synchronized (guest.targets) {
                for (String target : guest.targets) assertEquals("/health", target);
            }
        }
    }


    private static byte[] frame(int type, byte[] payload) {
        ByteBuffer result = ByteBuffer.allocate(20 + payload.length).putInt(0x584e4453).put((byte) type)
                .put((byte) 0).putShort((short) 0).putLong(123).putInt(payload.length).put(payload);
        return result.array();
    }

    private static byte[] exact(InputStream input, int length) throws IOException {
        byte[] bytes = new byte[length];
        for (int offset = 0; offset < length; ) {
            int count = input.read(bytes, offset, length - offset);
            if (count < 0) throw new IOException("unexpected EOF");
            offset += count;
        }
        return bytes;
    }

    private static String line(InputStream input) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int value; (value = input.read()) >= 0; ) {
            if (value == '\r') {
                if (input.read() != '\n') throw new IOException("bad line ending");
                return bytes.toString("US-ASCII");
            }
            if (bytes.size() >= 8192) throw new IOException("oversized line");
            bytes.write(value);
        }
        throw new IOException("unexpected EOF");
    }

    private static byte[] ascii(String value) { return value.getBytes(StandardCharsets.US_ASCII); }
}
