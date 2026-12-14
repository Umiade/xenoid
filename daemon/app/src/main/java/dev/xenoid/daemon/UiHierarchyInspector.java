package dev.xenoid.daemon;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.TaskInfo;
import android.app.UiAutomation;
import android.content.ComponentName;
import android.content.Context;
import android.graphics.Point;
import android.graphics.Rect;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.view.Display;
import android.view.Surface;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.FutureTask;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** The daemon APK is not a system-UID app. Run each capture in a one-shot system-UID process. */
public final class UiHierarchyInspector {
    static final String SCHEMA = "dev.xenoid.ui-hierarchy/v1";
    static final int MAX_BYTES = 1024 * 1024;
    static final int MAX_NODES = 4000;
    static final int MAX_DEPTH = 48;
    static final int CAPTURE_MS = 8000;
    private static final int MAX_FIELD_CHARS = 8192;
    private static final int POLL_MS = 50;
    private static final int HEADER_BYTES = 5; // rotation (one byte), then big-endian JSON length
    private static final String SOCKET_PREFIX = "xenoid-ui-";
    private static final Semaphore CAPTURE_SLOT = new Semaphore(1, true);

    private UiHierarchyInspector() { }

    static Map<String, Object> snapshot(Context context) {
        try (RootHelper.ConnectionHandle connection = RootHelper.newConnectionHandle()) {
            JSONObject json = capture(context, connection, CAPTURE_MS).json;
            Map<String, Object> result = new LinkedHashMap<>();
            json.keys().forEachRemaining(key -> result.put(key, json.opt(key)));
            return result;
        } catch (InterruptedException cancelled) {
            Thread.currentThread().interrupt();
            return error("ui_hierarchy_cancelled");
        } catch (TimeoutException timeout) {
            return error("ui_hierarchy_timeout");
        } catch (Failure failure) {
            return error(failure.getMessage());
        } catch (Exception failure) {
            return error("ui_hierarchy_unavailable");
        }
    }

    static final class Failure extends IOException {
        Failure(String code) { super(code); }
    }

    static final class Snapshot {
        final JSONObject json;
        final int rotation;

        Snapshot(JSONObject json, int rotation) {
            this.json = json;
            this.rotation = rotation;
        }

        int[] driverPoint(int x, int y) throws JSONException {
            int width = json.getInt("width");
            int height = json.getInt("height");
            switch (rotation) {
                case Surface.ROTATION_90: return new int[]{height - 1 - y, x};
                case Surface.ROTATION_180: return new int[]{width - 1 - x, height - 1 - y};
                case Surface.ROTATION_270: return new int[]{y, width - 1 - x};
                default: return new int[]{x, y};
            }
        }
    }

    static Snapshot capture(Context context, RootHelper.ConnectionHandle connection, long timeoutMs)
            throws Exception {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                Math.min(timeoutMs, CAPTURE_MS));
        while (!CAPTURE_SLOT.tryAcquire(Math.min(POLL_MS, remainingMs(deadline)),
                TimeUnit.MILLISECONDS)) {
            checkCancellation(connection);
        }
        try {
            checkCancellation(connection);
            return invokeCapture(context.getApplicationInfo().sourceDir, connection, deadline);
        } finally {
            CAPTURE_SLOT.release();
        }
    }

    private static Snapshot invokeCapture(String apk, RootHelper.ConnectionHandle connection,
            long deadline) throws Exception {
        String name = SOCKET_PREFIX + UUID.randomUUID();
        try (LocalServerSocket listener = new LocalServerSocket(name);
                RootHelper.ConnectionHandle helper = RootHelper.newConnectionHandle()) {
            String command = appProcessCommand(apk, UiHierarchyInspector.class.getName(), name,
                    Integer.toString(Process.myUid()), Integer.toString(remainingMs(deadline)));
            FutureTask<Map<String, Object>> worker = new FutureTask<>(
                    () -> RootHelper.exec(command, remainingMs(deadline), helper));
            new Thread(worker, "xenoid-ui-rootd").start();
            try (LocalSocket socket = accept(listener, worker, connection, deadline)) {
                InputStream input = socket.getInputStream();
                StructPollfd peer = new StructPollfd();
                peer.fd = socket.getFileDescriptor();
                peer.events = (short) OsConstants.POLLIN;
                StructPollfd[] descriptors = {peer};
                byte[] header = new byte[HEADER_BYTES];
                readFully(input, descriptors, header, connection, deadline);
                int rotation = header[0];
                int length = (header[1] & 255) << 24 | (header[2] & 255) << 16
                        | (header[3] & 255) << 8 | header[4] & 255;
                if (rotation < Surface.ROTATION_0 || rotation > Surface.ROTATION_270
                        || length <= 0 || length > MAX_BYTES) {
                    throw new Failure("ui_hierarchy_unavailable");
                }
                byte[] bytes = new byte[length];
                JSONObject payload;
                try {
                    readFully(input, descriptors, bytes, connection, deadline);
                    payload = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
                } finally {
                    Arrays.fill(bytes, (byte) 0);
                }
                requireHelperSuccess(worker.get(remainingMs(deadline), TimeUnit.MILLISECONDS));
                if (!payload.optBoolean("ok")) {
                    if ("ui_hierarchy_timeout".equals(payload.optString("error"))) {
                        throw new TimeoutException();
                    }
                    throw new Failure("ui_hierarchy_unavailable");
                }
                return new Snapshot(payload, rotation);
            } finally {
                // If transport or the caller timed out, rootd kills the one-shot process group.
                if (!worker.isDone()) helper.cancel();
            }
        }
    }

    private static LocalSocket accept(LocalServerSocket listener, FutureTask<Map<String, Object>> worker,
            RootHelper.ConnectionHandle connection, long deadline) throws Exception {
        StructPollfd fd = new StructPollfd();
        fd.fd = listener.getFileDescriptor();
        fd.events = (short) OsConstants.POLLIN;
        StructPollfd[] descriptors = {fd};
        while (true) {
            checkCancellation(connection);
            int timeout = worker.isDone() ? 0 : Math.min(POLL_MS, remainingMs(deadline));
            if (Os.poll(descriptors, timeout) > 0 && (fd.revents & OsConstants.POLLIN) != 0) {
                LocalSocket socket = listener.accept();
                try {
                    if (socket.getPeerCredentials().getUid() == Process.SYSTEM_UID) return socket;
                } catch (IOException failure) {
                    socket.close();
                    throw failure;
                }
                socket.close();
            } else if (worker.isDone()) {
                requireHelperSuccess(worker.get());
                throw new Failure("ui_hierarchy_unavailable");
            }
        }
    }

    private static void requireHelperSuccess(Map<String, Object> result) throws Exception {
        if (Boolean.TRUE.equals(result.get("ok"))) return;
        if ("rootd_command_timeout".equals(result.get("errorCode"))) throw new TimeoutException();
        if ("rootd_cancelled".equals(result.get("errorCode"))) throw new InterruptedException();
        throw new Failure("ui_hierarchy_unavailable");
    }

    private static void readFully(InputStream input, StructPollfd[] descriptors, byte[] data,
            RootHelper.ConnectionHandle connection, long deadline) throws Exception {
        for (int offset = 0; offset < data.length; ) {
            checkCancellation(connection);
            if (Os.poll(descriptors, Math.min(POLL_MS, remainingMs(deadline))) == 0) continue;
            int count = input.read(data, offset, data.length - offset);
            if (count < 0) throw new Failure("ui_hierarchy_unavailable");
            offset += count;
        }
    }

    private static void checkCancellation(RootHelper.ConnectionHandle connection) throws InterruptedException {
        if (connection.isCancelled() || Thread.currentThread().isInterrupted()) throw new InterruptedException();
    }

    private static int remainingMs(long deadline) throws TimeoutException {
        long remaining = deadline - System.nanoTime();
        if (remaining <= 0) throw new TimeoutException();
        return (int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining));
    }

    static String appProcessCommand(String classPath, String mainClass, String... args) {
        StringBuilder command = new StringBuilder("set -eu;z=$(pidof -s zygote64);"
                + "e=$(tr '\\000' '\\n' </proc/$z/environ);"
                + "b=$(printf '%s\\n' \"$e\" | sed -n 's/^BOOTCLASSPATH=//p');"
                + "d=$(printf '%s\\n' \"$e\" | sed -n 's/^DEX2OATBOOTCLASSPATH=//p');"
                + "[ -n \"$b\" ] && [ -n \"$d\" ] || exit 1;"
                + "ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_ART_ROOT=/apex/com.android.art "
                + "ANDROID_I18N_ROOT=/apex/com.android.i18n ANDROID_TZDATA_ROOT=/apex/com.android.tzdata "
                + "BOOTCLASSPATH=\"$b\" DEX2OATBOOTCLASSPATH=\"$d\" CLASSPATH=")
                .append(RootHelper.shellQuote(classPath))
                .append(" exec /system/bin/xenoid-app-process /system/bin ")
                .append(RootHelper.shellQuote(mainClass));
        for (String arg : args) command.append(' ').append(RootHelper.shellQuote(arg));
        return command.toString();
    }

    public static void main(String[] args) {
        int exit = 1;
        try {
            if (args.length != 3 || !args[0].matches(SOCKET_PREFIX + "[0-9a-f-]{36}")) return;
            int daemonUid = Integer.parseInt(args[1]);
            int budgetMs = Integer.parseInt(args[2]);
            if (budgetMs <= 0 || budgetMs > CAPTURE_MS) return;
            if (Os.getuid() == Process.ROOT_UID) {
                Os.setgid(Process.SYSTEM_UID);
                Os.setuid(Process.SYSTEM_UID);
            }
            if (Os.getuid() != Process.SYSTEM_UID) return;
            try (LocalSocket socket = new LocalSocket()) {
                socket.connect(new LocalSocketAddress(args[0]));
                if (socket.getPeerCredentials().getUid() != daemonUid) return;
                long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs);
                Snapshot result;
                try {
                    // API 35+ AccessibilityInteractionClient creates a Handler on
                    // the main Looper even when UiAutomation uses its own callbacks.
                    if (Looper.getMainLooper() == null) Looper.prepareMainLooper();
                    result = readAndroidWindow(deadline);
                } catch (TimeoutException timeout) {
                    result = new Snapshot(new JSONObject(error("ui_hierarchy_timeout")), 0);
                } catch (Exception failure) {
                    result = new Snapshot(new JSONObject(error("ui_hierarchy_unavailable")), 0);
                }
                byte[] bytes = result.json.toString().getBytes(StandardCharsets.UTF_8);
                try {
                    DataOutputStream output = new DataOutputStream(socket.getOutputStream());
                    output.writeByte(result.rotation);
                    output.writeInt(bytes.length);
                    output.write(bytes);
                    output.flush();
                    exit = 0;
                } finally {
                    Arrays.fill(bytes, (byte) 0);
                }
            }
        } catch (Exception failure) {
            // The reply channel is not available. Rootd only observes the failure exit.
        } finally {
            System.exit(exit);
        }
    }

    private static Snapshot readAndroidWindow(long deadline) throws Exception {
        Class<?> displays = Class.forName("android.hardware.display.DisplayManagerGlobal");
        Object displayManager = displays.getMethod("getInstance").invoke(null);
        Display display = (Display) displays.getMethod("getRealDisplay", int.class)
                .invoke(displayManager, Display.DEFAULT_DISPLAY);
        if (display == null) throw new Failure("ui_hierarchy_unavailable");
        Point size = new Point();
        display.getRealSize(size);
        int rotation = display.getRotation();
        ComponentName activity = foregroundActivity();

        // Android 13 framework descriptors: UiAutomation(Looper,IUiAutomationConnection),
        // UiAutomationConnection(), connectWithTimeout(int,long), and disconnect().
        // AccessibilityManagerService requires RETRIEVE_WINDOW_CONTENT on registration.
        Class<?> connectionType = Class.forName("android.app.UiAutomationConnection");
        Object connection = connectionType.getConstructor().newInstance();
        Method directDisconnect = connectionType.getMethod("disconnect");
        Method connect = UiAutomation.class.getMethod("connectWithTimeout", int.class, long.class);
        Method disconnect = UiAutomation.class.getMethod("disconnect");
        HandlerThread callbacks = new HandlerThread("xenoid-ui-callbacks");
        callbacks.start();
        try {
            UiAutomation automation = UiAutomation.class.getConstructor(Looper.class,
                    Class.forName("android.app.IUiAutomationConnection"))
                    .newInstance(callbacks.getLooper(), connection);
            boolean connected = false;
            long connectMs = Math.min(2000L, remainingMs(deadline));
            try {
                connect.invoke(automation, UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES, connectMs);
                connected = true;
                AccessibilityServiceInfo info = automation.getServiceInfo();
                if (info != null) {
                    info.flags |= AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                            | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS;
                    automation.setServiceInfo(info);
                }
                AccessibilityNodeInfo rootInfo = acquireActiveRoot(automation, activity, deadline);
                try (AndroidNode root = AndroidNode.wrap(rootInfo)) {
                    CharSequence pkg = root != null ? root.info.getPackageName()
                            : activity == null ? "" : activity.getPackageName();
                    String name = activity != null && pkg != null && activity.getPackageName().contentEquals(pkg)
                            ? activity.getClassName() : "";
                    return new Snapshot(serialize(pkg, name, size.x, size.y, root, deadline), rotation);
                }
            } catch (InvocationTargetException failure) {
                if (failure.getCause() instanceof TimeoutException) throw new TimeoutException();
                throw failure;
            } finally {
                if (connected) {
                    disconnect.invoke(automation);
                } else {
                    // A callback timeout can leave the server registration live even though
                    // the UiAutomation wrapper has no connected id. Release the Binder owner.
                    try {
                        directDisconnect.invoke(connection);
                    } catch (InvocationTargetException failure) {
                        if (!(failure.getCause() instanceof IllegalStateException)) throw failure;
                    }
                }
            }
        } finally {
            callbacks.quitSafely();
        }
    }

    private static AccessibilityNodeInfo acquireActiveRoot(
            UiAutomation automation, ComponentName activity, long deadline) throws InterruptedException {
        long settleUntil = Math.min(deadline, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1200L));
        String targetPkg = activity == null ? null : activity.getPackageName();
        while (true) {
            AccessibilityNodeInfo root = automation.getRootInActiveWindow();
            if (root != null) return root;
            List<AccessibilityWindowInfo> windows = automation.getWindows();
            if (windows != null) {
                AccessibilityNodeInfo fallback = null;
                for (AccessibilityWindowInfo window : windows) {
                    AccessibilityNodeInfo candidate = window == null ? null : window.getRoot();
                    if (candidate == null) continue;
                    CharSequence pkg = candidate.getPackageName();
                    if (window.isActive() || window.isFocused()
                            || (targetPkg != null && pkg != null && targetPkg.contentEquals(pkg))) {
                        if (fallback != null) fallback.recycle();
                        return candidate;
                    }
                    if (fallback == null) {
                        fallback = candidate;
                    } else {
                        candidate.recycle();
                    }
                }
                if (fallback != null) return fallback;
            }
            if (System.nanoTime() >= settleUntil) return null;
            Thread.sleep(50L);
        }
    }

    private static ComponentName foregroundActivity() throws ReflectiveOperationException {
        Class<?> tasks = Class.forName("android.app.ActivityTaskManager");
        TaskInfo focused = (TaskInfo) Class.forName("android.app.IActivityTaskManager")
                .getMethod("getFocusedRootTaskInfo").invoke(tasks.getMethod("getService").invoke(null));
        return focused == null ? null : focused.topActivity;
    }

    private static Map<String, Object> error(String code) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", false);
        result.put("schema", SCHEMA);
        result.put("error", code);
        return result;
    }

    interface Node extends AutoCloseable {
        JSONObject fields() throws JSONException;
        int childCount();
        Node child(int index);
        @Override default void close() { }
    }

    private static final class AndroidNode implements Node {
        private final AccessibilityNodeInfo info;

        AndroidNode(AccessibilityNodeInfo info) { this.info = info; }

        static AndroidNode wrap(AccessibilityNodeInfo info) {
            return info == null ? null : new AndroidNode(info);
        }

        @Override public JSONObject fields() throws JSONException {
            Rect bounds = new Rect();
            info.getBoundsInScreen(bounds);
            boolean password = info.isPassword();
            return new JSONObject()
                    .put("class", info.getClassName())
                    .put("text", password ? JSONObject.NULL : info.getText())
                    .put("desc", password ? JSONObject.NULL : info.getContentDescription())
                    .put("id", info.getViewIdResourceName())
                    .put("pkg", info.getPackageName())
                    .put("bounds", new JSONArray().put(bounds.left).put(bounds.top)
                            .put(bounds.right).put(bounds.bottom))
                    .put("clickable", info.isClickable()).put("scrollable", info.isScrollable())
                    .put("editable", info.isEditable()).put("focused", info.isFocused())
                    .put("enabled", info.isEnabled());
        }

        @Override public int childCount() { return info.getChildCount(); }
        @Override public Node child(int index) { return wrap(info.getChild(index)); }
        @Override public void close() { info.recycle(); }
    }

    static JSONObject serialize(CharSequence pkg, CharSequence activity, int width, int height, Node root,
            long deadline) throws JSONException, TimeoutException {
        JSONObject json = new JSONObject().put("ok", true).put("schema", SCHEMA)
                .put("activePackage", boundedText(pkg)).put("activeActivity", boundedText(activity))
                .put("width", width).put("height", height).put("truncated", false)
                .put("nodeCount", MAX_NODES).put("root", JSONObject.NULL);
        // Reserve the longest metadata spelling. Each node accounts for its empty children
        // array; inserting another child costs its object bytes and a separating comma.
        TreeWriter writer = new TreeWriter(MAX_BYTES - utf8Length(json.toString()) + 4, deadline);
        writer.truncated = tooLong(pkg) || tooLong(activity);
        JSONObject output = root == null ? null : writer.visit(root, 1, false);
        return json.put("nodeCount", writer.count).put("truncated", writer.truncated)
                .put("root", output == null ? JSONObject.NULL : output);
    }

    private static boolean tooLong(CharSequence value) {
        return value != null && value.length() > MAX_FIELD_CHARS;
    }

    private static String boundedText(CharSequence value) {
        if (value == null) return "";
        if (tooLong(value)) {
            int end = MAX_FIELD_CHARS;
            if (Character.isHighSurrogate(value.charAt(end - 1))) end--;
            value = value.subSequence(0, end);
        }
        return value.toString();
    }

    private static int utf8Length(String value) {
        int size = value.length();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c > 127 && c < 2048) size++;
            else if (Character.isHighSurrogate(c) && i + 1 < value.length()
                    && Character.isLowSurrogate(value.charAt(i + 1))) {
                size += 2;
                i++;
            } else if (c >= 2048 && !Character.isSurrogate(c)) size += 2;
        }
        return size;
    }

    private static final class TreeWriter {
        private static final String[] TEXT_FIELDS = {"class", "text", "desc", "id", "pkg"};
        private final long deadline;
        private int remainingBytes;
        private int count;
        private boolean truncated;
        private boolean full;

        TreeWriter(int remainingBytes, long deadline) {
            this.remainingBytes = remainingBytes;
            this.deadline = deadline;
        }

        JSONObject visit(Node node, int depth, boolean comma) throws JSONException, TimeoutException {
            remainingMs(deadline);
            JSONObject data = node.fields();
            for (String key : TEXT_FIELDS) {
                Object field = data.opt(key);
                CharSequence value = field instanceof CharSequence ? (CharSequence) field : "";
                if (tooLong(value)) truncated = true;
                data.put(key, boundedText(value));
            }
            JSONArray children = new JSONArray();
            data.put("children", children);
            int bytes = utf8Length(data.toString()) + (comma ? 1 : 0);
            if (bytes > remainingBytes) {
                truncated = full = true;
                return null;
            }
            remainingBytes -= bytes;
            count++;
            int childCount = node.childCount();
            for (int i = 0; i < childCount; i++) {
                if (depth == MAX_DEPTH || count == MAX_NODES || full) {
                    truncated = true;
                    break;
                }
                remainingMs(deadline);
                try (Node child = node.child(i)) {
                    if (child != null) {
                        JSONObject json = visit(child, depth + 1, children.length() != 0);
                        if (json != null) children.put(json);
                    }
                }
            }
            return data;
        }
    }
}

/** Exact, pre-order selector matching, independent of Android framework classes. */
final class UiSelector {
    private static final String[] SELECTOR_KEYS = {"text", "textContains", "id", "desc", "className"};
    private static final String[] NODE_KEYS = {"text", "text", "id", "desc", "class"};

    private final String[] criteria = new String[SELECTOR_KEYS.length];
    private final int index;

    UiSelector(JSONObject selector) {
        if (selector == null) throw new IllegalArgumentException("invalid_selector");
        int rules = 0;
        for (int i = 0; i < SELECTOR_KEYS.length; i++) {
            if (!selector.has(SELECTOR_KEYS[i])) continue;
            Object value = selector.opt(SELECTOR_KEYS[i]);
            if (!(value instanceof String) || (i == 1 && ((String) value).isEmpty())) {
                throw new IllegalArgumentException("invalid_selector");
            }
            criteria[i] = (String) value;
            rules++;
        }
        boolean indexed = selector.has("index");
        if ((rules == 0 && !indexed) || selector.length() != rules + (indexed ? 1 : 0)) {
            throw new IllegalArgumentException("invalid_selector");
        }
        index = indexed ? integer(selector.opt("index")) : 0;
        if (index < 0) throw new IllegalArgumentException("invalid_selector");
    }

    static JSONObject match(JSONObject root, JSONObject selector) {
        return new UiSelector(selector).match(root);
    }

    JSONObject match(JSONObject root) {
        return match(root, new int[]{index}, 1);
    }

    private JSONObject match(JSONObject node, int[] remaining, int depth) {
        if (node == null) return null;
        boolean matches = true;
        for (int i = 0; i < criteria.length; i++) {
            String expected = criteria[i];
            if (expected == null) continue;
            Object actual = node.opt(NODE_KEYS[i]);
            if (i == 1 ? !(actual instanceof String && ((String) actual).contains(expected))
                    : !expected.equals(actual)) {
                matches = false;
                break;
            }
        }
        if (matches && remaining[0]-- == 0) return node;
        JSONArray children = node.optJSONArray("children");
        if (children != null && depth < UiHierarchyInspector.MAX_DEPTH) {
            for (int i = 0; i < children.length(); i++) {
                JSONObject found = match(children.optJSONObject(i), remaining, depth + 1);
                if (found != null) return found;
            }
        }
        return null;
    }

    static int[] center(JSONObject node, Random random) {
        return center(node, Integer.MIN_VALUE, Integer.MIN_VALUE,
                Integer.MAX_VALUE, Integer.MAX_VALUE, random);
    }

    static int[] center(JSONObject node, int left, int top, int right, int bottom, Random random) {
        JSONArray bounds = node.optJSONArray("bounds");
        if (bounds == null || bounds.length() != 4) throw new IllegalArgumentException("invalid_bounds");
        return new int[]{
            centerAxis(Math.max(left, integer(bounds.opt(0))), Math.min(right, integer(bounds.opt(2))), random),
            centerAxis(Math.max(top, integer(bounds.opt(1))), Math.min(bottom, integer(bounds.opt(3))), random),
        };
    }

    static int centerAxis(int start, int end, Random random) {
        long span = (long) end - start;
        if (span <= 0) throw new IllegalArgumentException("empty_bounds");
        long center = start + (span - 1) / 2;
        long limit = Math.min(12, (span - 1) / 4);
        long jitter = limit == 0 ? 0 : Math.round(random.nextGaussian() * Math.min(6.0, limit / 2.0));
        return (int) (center + Math.max(-limit, Math.min(limit, jitter)));
    }

    static int integer(Object value) {
        if (!(value instanceof Integer || value instanceof Long)) throw new IllegalArgumentException();
        long number = ((Number) value).longValue();
        if (number < Integer.MIN_VALUE || number > Integer.MAX_VALUE) throw new IllegalArgumentException();
        return (int) number;
    }
}
