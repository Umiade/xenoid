package dev.xenoid.daemon;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionService;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONObject;
import org.junit.Test;

public class DaemonHttpServerTest {
    private static final String TOKEN = "0123456789abcdef0123456789abcdef";

    private static class Router implements DaemonHttpServer.Router {
        final AtomicInteger calls = new AtomicInteger();

        @Override public boolean authorized(String path, String controlToken, String agentToken) {
            return "/health".equals(path) || TOKEN.equals(controlToken);
        }

        @Override public int bodyLimit(String method, String path) { return 4096; }

        @Override public DaemonHttpServer.Response dispatch(String method, String path, String body, int rootBudgetMs) {
            calls.incrementAndGet();
            Map<String, Object> result = new LinkedHashMap<>();
            if ("/input/tap".equals(path)) {
                JsonRequest.requireMethod(method, "POST");
                JsonRequest request = new JsonRequest(body).requireKeys("x", "y");
                result.put("x", request.requireInt("x"));
                result.put("y", request.requireInt("y"));
            }
            result.put("ok", true);
            return new DaemonHttpServer.Response(200, result);
        }

        @Override public void stream(Socket client, String body) throws SocketException {
            throw new SocketException("unexpected raw stream");
        }

        @Override public void input(Socket client) throws SocketException {
            throw new SocketException("unexpected raw input");
        }
    }

    private static final class Fixture implements AutoCloseable {
        final ServerSocket listener = new ServerSocket(0, 128, InetAddress.getLoopbackAddress());
        final DaemonHttpServer server;

        Fixture(Router router) throws Exception {
            server = new DaemonHttpServer(listener, router);
            server.start();
        }

        Socket connect() throws Exception {
            Socket socket = new Socket(listener.getInetAddress(), listener.getLocalPort());
            socket.setSoTimeout(3000);
            return socket;
        }

        Reply request(String method, String path, String body) throws Exception {
            return request(method, path, body, "");
        }

        Reply request(String method, String path, String body, String headers) throws Exception {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            return raw(method + " " + path + " HTTP/1.1\r\nHost: localhost\r\n"
                    + "X-Xenoid-Token: " + TOKEN + "\r\n" + headers + "Content-Length: " + bytes.length
                    + "\r\n\r\n", bytes);
        }

        Reply raw(String header, byte[] body) throws Exception {
            try (Socket socket = connect()) {
                socket.getOutputStream().write(header.getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().write(body);
                socket.shutdownOutput();
                return new Reply(socket.getInputStream());
            }
        }

        @Override public void close() { server.close(); }
    }

    private static final class Reply {
        final int status;
        final String headers;
        final JSONObject body;

        Reply(InputStream input) throws Exception {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            String separator = "\r\n\r\n";
            int matched = 0;
            while (matched < separator.length()) {
                int value = input.read();
                assertTrue("response headers ended early", value >= 0);
                bytes.write(value);
                assertTrue("response headers exceeded bound", bytes.size() <= 32768);
                matched = value == separator.charAt(matched) ? matched + 1 : value == '\r' ? 1 : 0;
            }
            headers = new String(bytes.toByteArray(), StandardCharsets.US_ASCII);
            status = Integer.parseInt(headers.split(" ")[1]);
            int length = -1;
            for (String line : headers.split("\r\n")) {
                if (line.startsWith("Content-Length: ")) length = Integer.parseInt(line.substring(16));
            }
            assertTrue("response lacks bounded Content-Length", length >= 0 && length <= 4096);
            byte[] payload = new byte[length];
            int offset = 0;
            while (offset < length) {
                int count = input.read(payload, offset, length - offset);
                assertTrue("response body ended early", count > 0);
                offset += count;
            }
            body = new JSONObject(new String(payload, StandardCharsets.UTF_8));
        }
    }

    @Test public void missingFieldsAndWrongTypesReturnHttp400() throws Exception {
        try (Fixture fixture = new Fixture(new Router())) {
            for (String body : new String[]{"", "{}", "{\"x\":12}", "{\"x\":null,\"y\":20}",
                    "{\"x\":true,\"y\":20}", "{\"x\":\"12\",\"y\":20}", "{\"x\":12.5,\"y\":20}",
                    "{\"x\":12,\"x\":13,\"y\":20}", "{\"x\":12,\"y\":20}{}"}) {
                Reply response = fixture.request("POST", "/input/tap", body);
                assertEquals(body, 400, response.status);
                assertFalse(response.body.getBoolean("ok"));
                assertEquals("invalid_request", response.body.getString("error"));
            }
            assertEquals(400, fixture.request("GET", "/input/tap", "{\"x\":1,\"y\":2}").status);
            Reply valid = fixture.request("POST", "/input/tap", "{\"x\":12,\"y\":20}");
            assertEquals(200, valid.status);
            assertEquals(12, valid.body.getInt("x"));
            assertEquals(20, valid.body.getInt("y"));
        }
    }

    @Test public void authenticationPrecedesBodyReadsAndDispatch() throws Exception {
        Router router = new Router();
        try (Fixture fixture = new Fixture(router); Socket socket = fixture.connect()) {
            socket.getOutputStream().write(("POST /root/exec HTTP/1.1\r\nHost: localhost\r\n"
                    + "X-Xenoid-Timeout-Ms: 1000\r\nContent-Length: 4096\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            Reply response = new Reply(socket.getInputStream());
            assertEquals(401, response.status);
            assertEquals("unauthorized", response.body.getString("errorCode"));
            assertEquals(0, router.calls.get());
        }
    }

    @Test public void authenticatedRootBudgetAppliesToBothRoutesAndIsOptional() throws Exception {
        AtomicInteger budget = new AtomicInteger();
        Router router = new Router() {
            @Override public DaemonHttpServer.Response dispatch(String method, String path, String body, int rootBudgetMs) {
                budget.set(rootBudgetMs);
                return super.dispatch(method, path, body, rootBudgetMs);
            }
        };
        try (Fixture fixture = new Fixture(router)) {
            for (String path : new String[]{"/root/exec", "/app/install"}) {
                assertEquals(200, fixture.request("POST", path, "{}").status);
                assertEquals(RootHelper.DEFAULT_EXEC_TIMEOUT_MS, budget.get());
                assertEquals(200, fixture.request("POST", path, "{}", "X-Xenoid-Timeout-Ms: 1600\r\n").status);
                assertTrue("Android expanded the root budget", budget.get() >= 100 && budget.get() <= 1600);
                for (String headers : new String[]{"X-Xenoid-Timeout-Ms: 99\r\n",
                        "X-Xenoid-Timeout-Ms: 230001\r\n", "X-Xenoid-Timeout-Ms: NaN\r\n",
                        "X-Xenoid-Timeout-Ms: 1600\r\nx-xenoid-timeout-ms: 1700\r\n"}) {
                    assertEquals(400, fixture.request("POST", path, "{}", headers).status);
                }
            }
            assertEquals(4, router.calls.get());
        }
    }

    @Test public void malformedFramingAndBodiesNeverDispatch() throws Exception {
        Router router = new Router();
        try (Fixture fixture = new Fixture(router)) {
            String prefix = "POST /input/tap HTTP/1.1\r\nX-Xenoid-Token: " + TOKEN + "\r\n";
            for (String header : new String[]{"Content-Length: 0\r\nContent-Length: 0",
                    "Content-Length: -1", "Content-Length: +1", "Content-Length: 2147483648",
                    "Transfer-Encoding: chunked", "Content-Length : 0", " invalid: header",
                    "X-Xenoid-Token: " + TOKEN}) {
                assertEquals(header, 400, fixture.raw(prefix + header + "\r\n\r\n", new byte[0]).status);
            }
            assertEquals(400, fixture.raw(prefix + "Content-Length: 4097\r\n\r\n", new byte[0]).status);
            assertEquals(400, fixture.raw(prefix + "Content-Length: 10\r\n\r\n", new byte[]{'{', '}'}).status);
            assertEquals(400, fixture.raw(prefix + "Content-Length: 2\r\n\r\n", new byte[]{(byte) 0xc3, '('}).status);
            assertEquals(400, fixture.raw("GET /health HTTP/1.1\n\n", new byte[0]).status);
            assertEquals(0, router.calls.get());
        }
    }

    @Test public void drippedHeadersCannotExtendTheAbsoluteDeadline() throws Exception {
        Router router = new Router();
        ScheduledExecutorService writer = Executors.newSingleThreadScheduledExecutor();
        try (Fixture fixture = new Fixture(router); Socket socket = fixture.connect()) {
            socket.setSoTimeout(7000);
            socket.getOutputStream().write("GET /health HTTP/1.1\r\nX-Slow: ".getBytes(StandardCharsets.US_ASCII));
            writer.scheduleAtFixedRate(() -> {
                try { socket.getOutputStream().write('x'); } catch (Exception closed) { }
            }, 0, 20, TimeUnit.MILLISECONDS);
            long started = System.nanoTime();
            Reply response = new Reply(socket.getInputStream());
            assertEquals(400, response.status);
            assertTrue("dripped bytes extended the request deadline",
                    System.nanoTime() - started < TimeUnit.SECONDS.toNanos(7));
            assertEquals(0, router.calls.get());
        } finally {
            writer.shutdownNow();
        }
    }

    @Test public void longQueueSaturationLeavesHealthResponsiveAndReturnsRetryAfter() throws Exception {
        CountDownLatch entered = new CountDownLatch(4);
        CountDownLatch release = new CountDownLatch(1);
        Router router = new Router() {
            @Override public DaemonHttpServer.Response dispatch(String method, String path, String body, int rootBudgetMs) {
                if (!"/health".equals(path) && !("GET".equals(method) && "/keybox/status".equals(path))) {
                    entered.countDown();
                    try { release.await(); } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                return super.dispatch(method, path, body, rootBudgetMs);
            }
        };
        ExecutorService workers = Executors.newFixedThreadPool(13);
        try (Fixture fixture = new Fixture(router)) {
            CompletionService<Reply> replies = new ExecutorCompletionService<>(workers);
            String[] paths = {"/camera/source", "/camera/self-test/start", "/keybox/source",
                    "/automation/run", "/keybox/status"};
            for (int index = 0; index < 13; index++) {
                final String path = paths[index % paths.length];
                replies.submit(() -> fixture.request("POST", path, "/keybox/status".equals(path) ? "" : "{}"));
            }
            try {
                assertTrue("long workers did not start", entered.await(2, TimeUnit.SECONDS));
                Future<Reply> rejected = replies.poll(2, TimeUnit.SECONDS);
                assertNotNull("full long queue did not reject", rejected);
                Reply busy = rejected.get();
                assertEquals(503, busy.status);
                assertTrue(busy.headers.contains("\r\nRetry-After: 1"));
                assertEquals("daemon_busy", busy.body.getString("error"));
                assertFalse(busy.body.getBoolean("ok"));
                assertEquals(200, fixture.request("GET", "/health", "").status);
                assertEquals(200, fixture.request("GET", "/keybox/status", "").status);
            } finally {
                release.countDown();
            }
            for (int index = 0; index < 12; index++) {
                Future<Reply> completed = replies.poll(2, TimeUnit.SECONDS);
                assertNotNull(completed);
                assertEquals(200, completed.get().status);
            }
            assertEquals(200, fixture.request("POST", "/automation/run", "{}").status);
        } finally {
            release.countDown();
            workers.shutdownNow();
        }
    }

    @Test public void expiredQueuedRootCommandNeverDispatches() throws Exception {
        CountDownLatch entered = new CountDownLatch(4);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch admitted = new CountDownLatch(1);
        Router router = new Router() {
            @Override public int bodyLimit(String method, String path) {
                if ("/root/exec".equals(path)) admitted.countDown();
                return super.bodyLimit(method, path);
            }

            @Override public DaemonHttpServer.Response dispatch(String method, String path, String body, int rootBudgetMs) {
                if ("/camera/source".equals(path)) {
                    entered.countDown();
                    try { release.await(); } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                return super.dispatch(method, path, body, rootBudgetMs);
            }
        };
        ExecutorService workers = Executors.newFixedThreadPool(5);
        try (Fixture fixture = new Fixture(router)) {
            for (int index = 0; index < 4; index++) {
                workers.submit(() -> fixture.request("POST", "/camera/source", "{}"));
            }
            assertTrue(entered.await(2, TimeUnit.SECONDS));
            Future<Reply> expired = workers.submit(() -> fixture.request(
                    "POST", "/root/exec", "{}", "X-Xenoid-Timeout-Ms: 1000\r\n"));
            assertTrue(admitted.await(2, TimeUnit.SECONDS));
            Thread.sleep(1000);
            release.countDown();
            Reply reply = expired.get(2, TimeUnit.SECONDS);
            assertEquals(504, reply.status);
            assertEquals("rootd_command_timeout", reply.body.getString("errorCode"));
        } finally {
            release.countDown();
            workers.shutdownNow();
        }
    }

    @Test public void fullFastQueueReturns503AndShutdownClosesQueuedSockets() throws Exception {
        List<Socket> held = new ArrayList<>();
        try (Fixture fixture = new Fixture(new Router())) {
            try {
                for (int index = 0; index < 80; index++) {
                    Socket socket = fixture.connect();
                    held.add(socket);
                    socket.getOutputStream().write('G');
                }
                Reply busy = fixture.request("GET", "/health", "");
                assertEquals(503, busy.status);
                assertEquals("daemon_busy", busy.body.getString("error"));
                assertTrue(busy.headers.contains("\r\nRetry-After: 1"));
                fixture.server.close();
                for (Socket socket : held) {
                    try {
                        assertEquals(-1, socket.getInputStream().read());
                    } catch (SocketException reset) {
                        // Either FIN or RST proves shutdown did not retain a queued client.
                    }
                }
            } finally {
                for (Socket socket : held) socket.close();
            }
        }
    }
}
