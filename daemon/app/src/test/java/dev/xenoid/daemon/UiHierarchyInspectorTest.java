package dev.xenoid.daemon;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.IntFunction;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.junit.Test;

public class UiHierarchyInspectorTest {
    private static final class Node implements UiHierarchyInspector.Node {
        final String text;
        final int count;
        final IntFunction<Node> children;

        Node(String text, int count, IntFunction<Node> children) {
            this.text = text;
            this.count = count;
            this.children = children;
        }

        Node(String text, Node... children) { this(text, children.length, i -> children[i]); }

        @Override public JSONObject fields() throws JSONException {
            return widget(text, "", "", "android.view.View", 0, 0, 40, 40);
        }
        @Override public int childCount() { return count; }
        @Override public Node child(int index) { return children.apply(index); }
    }

    private static JSONObject widget(String text, String desc, String id, String className,
            int left, int top, int right, int bottom) throws JSONException {
        return new JSONObject().put("text", text).put("desc", desc).put("id", id)
                .put("class", className).put("pkg", "com.example.app")
                .put("bounds", new JSONArray().put(left).put(top).put(right).put(bottom))
                .put("children", new JSONArray()).put("enabled", true).put("clickable", true)
                .put("focused", false).put("scrollable", false).put("editable", false);
    }

    private static JSONObject serialize(Node root) throws Exception {
        return UiHierarchyInspector.serialize("com.example.app", "com.example.app.Main", 500, 1000,
                root, System.nanoTime() + TimeUnit.SECONDS.toNanos(3));
    }

    @Test public void nodeLimitKeepsACompleteTreePrefixAndCountsRoot() throws Exception {
        JSONObject result = serialize(new Node("root", 5000, i -> new Node("child" + i)));
        assertEquals("dev.xenoid.ui-hierarchy/v1", result.getString("schema"));
        assertEquals("com.example.app.Main", result.getString("activeActivity"));
        assertEquals(500, result.getInt("width"));
        assertTrue(result.getBoolean("truncated"));
        assertEquals(4000, result.getInt("nodeCount"));
        JSONArray children = result.getJSONObject("root").getJSONArray("children");
        assertEquals(3999, children.length());
        assertEquals("child3998", children.getJSONObject(3998).getString("text"));
    }

    @Test public void depthLimitDoesNotLoseShallowSiblings() throws Exception {
        Node branch = new Node("leaf");
        for (int i = 0; i < 70; i++) branch = new Node("deep" + i, branch);
        JSONObject result = serialize(new Node("root", branch, new Node("sibling")));
        JSONObject root = result.getJSONObject("root");
        JSONObject cursor = root;
        int depth = 1;
        while (cursor.getJSONArray("children").length() > 0) {
            cursor = cursor.getJSONArray("children").getJSONObject(0);
            depth++;
        }
        assertEquals(48, depth);
        assertEquals(49, result.getInt("nodeCount"));
        assertTrue(result.getBoolean("truncated"));
        assertEquals("sibling", root.getJSONArray("children").getJSONObject(1).getString("text"));
    }

    @Test public void utf8AndJsonEscapesBothConsumeTheByteBudget() throws Exception {
        String text = String.join("", Collections.nCopies(900, "\u4e2d\ud83d\ude80\b\n\"\u0001/"));
        JSONObject tree = serialize(new Node("root", 120, i -> new Node(text)));
        byte[] wire = tree.toString().getBytes(StandardCharsets.UTF_8);
        assertTrue(wire.length <= 1024 * 1024);
        JSONObject decoded = new JSONObject(new String(wire, StandardCharsets.UTF_8));
        JSONArray children = decoded.getJSONObject("root").getJSONArray("children");
        assertTrue(decoded.getBoolean("truncated"));
        assertTrue(children.length() > 0 && children.length() < 120);
        assertEquals(children.length() + 1, decoded.getInt("nodeCount"));
        assertEquals(text, children.getJSONObject(children.length() - 1).getString("text"));
    }

    @Test public void oversizedRootTextKeepsASerializableRootWithoutSplittingUnicode() throws Exception {
        String prefix = String.join("", Collections.nCopies(8191, "t"));
        JSONObject tree = serialize(new Node(prefix + "\ud83d\ude80 trailing"));
        assertTrue(tree.getBoolean("truncated"));
        assertEquals(prefix, tree.getJSONObject("root").getString("text"));
        assertEquals(1, tree.getInt("nodeCount"));
    }

    @Test public void selectorsCombinePredicatesAndIndexInTreeOrder() throws Exception {
        JSONObject first = widget("Open file", "document", "com.example.app:id/item", "Row", 0, 0, 50, 30);
        JSONObject second = widget("Open file", "document", "com.example.app:id/item", "Row", 0, 30, 50, 60);
        JSONObject decoy = widget("Open file", "folder", "com.example.app:id/item", "Row", 0, 60, 50, 90);
        JSONObject root = widget("Root", "", "", "Panel", 0, 0, 50, 100)
                .put("children", new JSONArray().put(decoy).put(first).put(second));
        JSONObject selector = new JSONObject().put("text", "Open file").put("textContains", "pen")
                .put("desc", "document").put("id", "com.example.app:id/item").put("className", "Row");
        assertSame(first, UiSelector.match(root, selector));
        assertSame(second, UiSelector.match(root, selector.put("index", 1)));
        assertNull(UiSelector.match(root, selector.put("index", 2)));
        assertNull(UiSelector.match(root, selector.put("text", "Open")));
        assertThrows(IllegalArgumentException.class, () -> UiSelector.match(root, selector.put("index", "1")));
        assertThrows(IllegalArgumentException.class, () -> UiSelector.match(root, new JSONObject().put("id", 1)));
        assertThrows(IllegalArgumentException.class, () -> UiSelector.match(root, new JSONObject().put("class", "Row")));
    }

    @Test public void eachSelectorFieldSelectsOnlyItsOwnTarget() throws Exception {
        JSONObject one = widget("Save", "save button", "save-id", "SaveButton", 0, 0, 40, 40);
        JSONObject two = widget("Cancel", "cancel button", "cancel-id", "CancelButton", 0, 40, 40, 80);
        JSONObject root = widget("screen", "", "", "Panel", 0, 0, 40, 80)
                .put("children", new JSONArray().put(one).put(two));
        for (String[] rule : new String[][]{
                {"text", "Cancel"}, {"textContains", "anc"}, {"id", "cancel-id"},
                {"desc", "cancel button"}, {"className", "CancelButton"}}) {
            assertSame(two, UiSelector.match(root, new JSONObject().put(rule[0], rule[1])));
            assertNull(UiSelector.match(root, new JSONObject().put(rule[0], "not present")));
        }
        assertSame(two, UiSelector.match(root, new JSONObject().put("index", 2)));
    }

    @Test public void gaussianOffsetAndClippingStayInsideExclusiveBounds() throws Exception {
        JSONObject node = widget("target", "", "", "Button", -10, 70, 22, 100);
        Random random = new Random(451L);
        for (int i = 0; i < 128; i++) {
            int[] xy = UiSelector.center(node, 0, 0, 18, 80, random);
            assertTrue(xy[0] >= 0 && xy[0] < 18);
            assertTrue(xy[1] >= 70 && xy[1] < 80);
        }
        Random outlier = new Random() {
            @Override public double nextGaussian() { return 1000; }
        };
        assertArrayEquals(new int[]{-3, -7}, UiSelector.center(
                widget("pixel", "", "", "Button", -3, -7, -2, -6), outlier));
        int[] high = UiSelector.center(node, outlier);
        assertTrue(high[0] < 22 && high[1] < 100);
        assertThrows(IllegalArgumentException.class,
                () -> UiSelector.center(node, 22, 0, 50, 100, random));
    }

    @Test public void selectorTextFocusesTheVisibleRotatedNodeBeforeInjecting() throws Exception {
        JSONObject field = widget("", "", "email", "TextInput", 110, -20, 130, 10).put("editable", true);
        JSONObject tree = new JSONObject().put("root", field).put("width", 160).put("height", 100);
        TestBackend backend = new TestBackend(new UiHierarchyInspector.Snapshot(tree, 1));
        JsBridgeAutomationEngine.UiActions actions = new JsBridgeAutomationEngine.UiActions(backend,
                System.nanoTime() + TimeUnit.SECONDS.toNanos(2), new CountDownLatch(1), new Random(17));
        JSONObject request = new JSONObject().put("op", "inputText").put("text", "test@example.invalid")
                .put("selector", new JSONObject().put("id", "email"));
        assertEquals(Boolean.TRUE, actions.perform(request).get("ok"));
        assertEquals(2, backend.events.size());
        int[] tap = (int[]) backend.events.get(0);
        assertTrue(tap[0] >= 90 && tap[0] < 100);
        assertTrue(tap[1] >= 110 && tap[1] < 130);
        assertEquals("test@example.invalid", backend.events.get(1));
        backend.events.clear();
        backend.tapOk = false;
        assertEquals(Boolean.FALSE, actions.perform(request).get("ok"));
        assertEquals(1, backend.events.size());
        assertTrue(backend.events.get(0) instanceof int[]);
    }

    @Test public void longPressScrollAndHardwareKeysUseNativeBackendCoordinates() throws Exception {
        JSONObject view = widget("list", "", "list", "List", 20, 30, 120, 210).put("scrollable", true);
        JSONObject tree = new JSONObject().put("root", view).put("width", 200).put("height", 300);
        TestBackend backend = new TestBackend(new UiHierarchyInspector.Snapshot(tree, 0));
        JsBridgeAutomationEngine.UiActions actions = new JsBridgeAutomationEngine.UiActions(backend,
                System.nanoTime() + TimeUnit.SECONDS.toNanos(2), new CountDownLatch(1), new Random(4));
        actions.perform(new JSONObject().put("op", "longPress").put("selector", new JSONObject().put("id", "list"))
                .put("durationMs", 800));
        List<?> press = (List<?>) backend.events.get(0);
        assertEquals(800, press.get(2));
        assertTrue((Integer) press.get(0) >= 20 && (Integer) press.get(0) < 120);
        assertTrue((Integer) press.get(1) >= 30 && (Integer) press.get(1) < 210);
        actions.perform(new JSONObject().put("op", "scroll").put("direction", "down"));
        List<?> swipe = (List<?>) backend.events.get(1);
        assertEquals(swipe.get(0), swipe.get(2));
        assertTrue((Integer) swipe.get(1) > (Integer) swipe.get(3));
        assertTrue((Integer) swipe.get(1) < 210 && (Integer) swipe.get(3) >= 30);
        actions.key("home");
        assertEquals(172, backend.events.get(2));
        assertNull(actions.perform(new JSONObject().put("op", "waitFor").put("timeoutMs", 0)
                .put("selector", new JSONObject().put("id", "absent"))).get("node"));
    }

    @Test public void jobsEnforceAdmissionAndCancelTheActualRunningOperation() throws Exception {
        JsBridgeAutomationEngine.Jobs jobs = new JsBridgeAutomationEngine.Jobs();
        CountDownLatch started = new CountDownLatch(4);
        CountDownLatch hold = new CountDownLatch(1);
        CountDownLatch interrupted = new CountDownLatch(1);
        List<String> ids = new ArrayList<>();
        try {
            for (int i = 0; i < 4; i++) {
                Map<String, Object> job = jobs.start("job " + i, 1800000, i == 0, (deadline, progress) -> {
                    progress.step("ui.tap", true);
                    started.countDown();
                    try {
                        hold.await();
                    } catch (InterruptedException cancelled) {
                        interrupted.countDown();
                        throw cancelled;
                    }
                    return success("finished");
                });
                assertEquals("running", job.get("status"));
                ids.add((String) job.get("jobId"));
            }
            assertTrue(started.await(2, TimeUnit.SECONDS));
            assertEquals("automation_busy", jobs.start("fifth", 1000, false, (d, p) -> success(null)).get("error"));
            assertEquals("invalid_request", jobs.start("short", 999, false, (d, p) -> success(null)).get("error"));
            assertEquals("invalid_request", jobs.start("long", 1800001, false, (d, p) -> success(null)).get("error"));
            String privileged = ids.get(0);
            assertEquals("automation_job_not_found", jobs.cancel(privileged, false).get("error"));
            assertEquals("running", jobs.status(privileged, true).get("status"));
            assertEquals(3, jobs.list(false).size());
            String cancelledId = ids.get(1);
            assertEquals(1, jobs.status(cancelledId, false).get("stepsCompleted"));
            assertEquals("cancelled", jobs.cancel(cancelledId, false).get("status"));
            assertTrue(interrupted.await(2, TimeUnit.SECONDS));
        } finally {
            hold.countDown();
        }
        assertEquals("cancelled", terminal(jobs, ids.get(1)).get("status"));
        assertEquals("succeeded", terminal(jobs, ids.get(2)).get("status"));
        assertEquals("finished", terminal(jobs, ids.get(3)).get("result"));
    }

    @Test public void completedJobsEvictLeastRecentlyUsedAndBoundProgress() throws Exception {
        JsBridgeAutomationEngine.Jobs jobs = new JsBridgeAutomationEngine.Jobs();
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 32; i++) {
            String id = (String) jobs.start("complete", 1000, false, (d, progress) -> {
                progress.step("device.key", true);
                return success("done");
            }).get("jobId");
            assertEquals("succeeded", terminal(jobs, id).get("status"));
            ids.add(id);
        }
        assertEquals("done", jobs.status(ids.get(0), true).get("result"));
        String newId = (String) jobs.start("bounded", 1000, false, (d, progress) -> {
            for (int i = 0; i < 170; i++) progress.step("ui.find", true);
            throw new TimeoutException();
        }).get("jobId");
        Map<String, Object> last = terminal(jobs, newId);
        assertEquals("timed_out", last.get("status"));
        assertEquals("automation_timeout", last.get("error"));
        assertEquals(170, last.get("stepsCompleted"));
        List<?> steps = (List<?>) last.get("steps");
        assertEquals(128, steps.size());
        assertEquals(169, ((Map<?, ?>) steps.get(127)).get("index"));
        assertEquals("automation_job_not_found", jobs.status(ids.get(1), true).get("error"));
        assertEquals("succeeded", jobs.status(ids.get(0), true).get("status"));
        assertEquals(32, jobs.list(true).size());
    }

    private static Map<String, Object> terminal(JsBridgeAutomationEngine.Jobs jobs, String id)
            throws InterruptedException {
        long stop = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        Map<String, Object> status;
        do {
            status = jobs.status(id, true);
            if (!"running".equals(status.get("status"))) return status;
            Thread.sleep(1);
        } while (System.nanoTime() < stop);
        throw new AssertionError("Job did not reach terminal state: " + status);
    }

    private static Map<String, Object> success(Object value) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", true);
        result.put("result", value);
        return result;
    }

    private static final class TestBackend implements JsBridgeAutomationEngine.ActionBackend {
        final List<Object> events = new ArrayList<>();
        final UiHierarchyInspector.Snapshot snapshot;
        boolean tapOk = true;

        TestBackend(UiHierarchyInspector.Snapshot snapshot) { this.snapshot = snapshot; }
        @Override public UiHierarchyInspector.Snapshot hierarchy(long timeoutMs) { return snapshot; }
        @Override public Map<String, Object> tap(int x, int y) {
            events.add(new int[]{x, y});
            return Collections.singletonMap("ok", tapOk);
        }
        @Override public Map<String, Object> longPress(int x, int y, int durationMs) {
            events.add(Arrays.asList(x, y, durationMs));
            return success(null);
        }
        @Override public Map<String, Object> swipe(int x1, int y1, int x2, int y2, int durationMs) {
            events.add(Arrays.asList(x1, y1, x2, y2, durationMs));
            return success(null);
        }
        @Override public Map<String, Object> text(String text) {
            events.add(text);
            return success(null);
        }
        @Override public Map<String, Object> key(int linuxKeycode) {
            events.add(linuxKeycode);
            return success(null);
        }
    }
}
