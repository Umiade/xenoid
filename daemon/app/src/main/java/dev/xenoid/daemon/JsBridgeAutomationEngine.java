package dev.xenoid.daemon;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.util.*;
import java.util.concurrent.*;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

final class JsBridgeAutomationEngine {
    private static final int TIMEOUT_MS = 30000;
    private static final int MAX_JOB_TIMEOUT_MS = 1800000;
    private static final int MAX_JOB_STEPS = 128;
    private static final int MAX_RESULT_CHARS = 64 * 1024;
    private static final int MAX_SYNC_STEP_CHARS = 256 * 1024;
    private static final Jobs JOBS = new Jobs();

    static Map<String, Object> run(Context context, String name, String rawScript) {
        Map<String, Object> result;
        try {
            Object source = new JSONObject(rawScript).opt("script");
            if (!(source instanceof String) || ((String) source).trim().isEmpty()) {
                throw new IllegalArgumentException();
            }
            result = runSource(context, (String) source, deadline(TIMEOUT_MS), true, null);
        } catch (JSONException | IllegalArgumentException invalid) {
            result = error("automation_script_invalid");
        }
        result.put("taskId", UUID.randomUUID().toString());
        result.put("name", name);
        result.put("language", "js-webview-bridge");
        return result;
    }

    static Map<String, Object> startJob(Context context, String name, String source, long timeoutMs) {
        return startJob(context, name, source, timeoutMs, true);
    }

    static Map<String, Object> startJob(Context context, String name, String source, long timeoutMs,
            boolean allowPrivileged) {
        if (source == null || source.trim().isEmpty()) return error("automation_script_invalid");
        return JOBS.start(name, timeoutMs, allowPrivileged, (end, progress) ->
                runSource(context, source, end, allowPrivileged, progress));
    }

    static Map<String, Object> jobStatus(String jobId) { return jobStatus(jobId, true); }
    static Map<String, Object> cancelJob(String jobId) { return cancelJob(jobId, true); }
    static Map<String, Object> listJobs() { return listJobs(true); }
    static Map<String, Object> jobStatus(String jobId, boolean includePrivileged) {
        return JOBS.status(jobId, includePrivileged);
    }
    static Map<String, Object> cancelJob(String jobId, boolean includePrivileged) {
        return JOBS.cancel(jobId, includePrivileged);
    }
    static Map<String, Object> listJobs(boolean includePrivileged) {
        return map("ok", true, "jobs", JOBS.list(includePrivileged));
    }

    static Map<String, Object> uiAction(Context context, JSONObject request) {
        try (RootHelper.ConnectionHandle connection = RootHelper.newConnectionHandle();
                RootHelper.ConnectionScope ignored = RootHelper.bindConnectionHandle(connection)) {
            connection.setTimeoutCapMs(TIMEOUT_MS);
            UiActions actions = new UiActions(new DaemonActionBackend(context, connection),
                    deadline(TIMEOUT_MS), new CountDownLatch(1), new Random());
            return actions.perform(request);
        } catch (IllegalArgumentException | JSONException invalid) {
            return error("invalid_request");
        } catch (ActionFailure | UiHierarchyInspector.Failure failure) {
            return error(failure.getMessage());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return error("automation_cancelled");
        } catch (TimeoutException timeout) {
            return error("automation_timeout");
        } catch (Exception failure) {
            return error("automation_action_failed");
        }
    }

    private static Map<String, Object> runSource(Context context, String source, long end,
            boolean allowPrivileged, StepSink progress) {
        if (Looper.myLooper() == Looper.getMainLooper()) return error("automation_main_thread");
        Bridge bridge = new Bridge(context, end, allowPrivileged, progress);
        Handler main = new Handler(Looper.getMainLooper());
        WebView[] web = new WebView[1];
        try {
            main.post(() -> {
                if (bridge.finished()) return;
                try {
                    web[0] = new WebView(context);
                    web[0].getSettings().setJavaScriptEnabled(true);
                    web[0].getSettings().setAllowFileAccess(false);
                    web[0].getSettings().setAllowContentAccess(false);
                    web[0].getSettings().setBlockNetworkLoads(true);
                    web[0].addJavascriptInterface(bridge, "xenoidNative");
                    web[0].setWebViewClient(new WebViewClient() {
                        private boolean started;
                        @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                            return true;
                        }
                        @Override public void onPageFinished(WebView view, String url) {
                            if (started || bridge.finished()) return;
                            started = true;
                            try {
                                view.evaluateJavascript(wrap(source), null);
                            } catch (RuntimeException failure) {
                                bridge.fail("automation_webview_failed");
                            }
                        }
                        @Override public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                            bridge.fail("automation_webview_failed");
                            return true;
                        }
                    });
                    web[0].loadDataWithBaseURL("https://xenoid.invalid/",
                            "<!doctype html><html></html>", "text/html", "UTF-8", null);
                } catch (RuntimeException failure) {
                    bridge.fail("automation_webview_failed");
                }
            });
            if (!bridge.done.await(Math.max(0L, end - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                bridge.fail("automation_timeout");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            bridge.fail("automation_cancelled");
        } finally {
            bridge.connection.cancel();
            main.post(() -> {
                if (web[0] != null) {
                    web[0].removeJavascriptInterface("xenoidNative");
                    web[0].destroy();
                }
            });
        }
        return bridge.snapshot();
    }

    private static String wrap(String source) {
        return "(async()=>{let url;try{" +
            "const call=(value)=>{const r=JSON.parse(value);" +
            "if(r.ok!==true)throw new Error('automation_action_failed');return r;};" +
            "const action=(op,args)=>call(xenoidNative.uiAction(JSON.stringify({op,...args})));" +
            "const ui={find:async(selector)=>action('find',{selector}).node," +
            "waitFor:async(selector,timeoutMs=5000)=>action('waitFor',{selector,timeoutMs}).node," +
            "exists:async(selector)=>action('exists',{selector}).exists," +
            "tap:async(selector)=>action('tap',{selector})," +
            "longPress:async(selector,durationMs=600)=>action('longPress',{selector,durationMs})," +
            "inputText:async(selector,text)=>action('inputText',{selector,text})," +
            "scroll:async(direction)=>action('scroll',{direction})};" +
            "const device={key:async(name)=>call(xenoidNative.key(name))," +
            "back:async()=>call(xenoidNative.key('back')),home:async()=>call(xenoidNative.key('home'))};" +
            "const xenoid={ui,device," +
            "tap:async(x,y)=>call(xenoidNative.tap(x,y))," +
            "swipe:async(x1,y1,x2,y2,d=300)=>call(xenoidNative.swipe(x1,y1,x2,y2,d))," +
            "sleep:async(ms)=>call(xenoidNative.sleep(ms))," +
            "shell:async(c)=>call(xenoidNative.shell(String(c)))," +
            "launch:async(c)=>call(xenoidNative.launch(String(c)))," +
            "install:async(p)=>call(xenoidNative.install(String(p)))," +
            "uninstall:async(p)=>call(xenoidNative.uninstall(String(p)))," +
            "set:async(f,v)=>call(xenoidNative.set(String(f),String(v)))" +
            "};url=URL.createObjectURL(new Blob([" + JSONObject.quote(source) +
            "],{type:'text/javascript'}));const mod=await import(url);" +
            "if(typeof mod.default!=='function')throw new Error('missing task');" +
            "const result=await mod.default(xenoid,{ui,device});" +
            "xenoidNative.complete(JSON.stringify({ok:!(result&&result.ok===false),result}));" +
            "}catch(e){xenoidNative.complete(JSON.stringify({ok:false,error:'automation_script_failed'}));}" +
            "finally{if(url)URL.revokeObjectURL(url);}})()";
    }

    interface ActionBackend {
        UiHierarchyInspector.Snapshot hierarchy(long timeoutMs) throws Exception;
        Map<String, Object> tap(int x, int y);
        Map<String, Object> longPress(int x, int y, int durationMs);
        Map<String, Object> swipe(int x1, int y1, int x2, int y2, int durationMs);
        Map<String, Object> text(String text);
        Map<String, Object> key(int linuxKeycode);
    }

    private static final class DaemonActionBackend implements ActionBackend {
        private final Context context;
        private final RootHelper.ConnectionHandle connection;

        DaemonActionBackend(Context context, RootHelper.ConnectionHandle connection) {
            this.context = context;
            this.connection = connection;
        }

        @Override public UiHierarchyInspector.Snapshot hierarchy(long timeoutMs) throws Exception {
            return UiHierarchyInspector.capture(context, connection, timeoutMs);
        }
        @Override public Map<String, Object> tap(int x, int y) { return RootHelper.inputTap(x, y); }
        @Override public Map<String, Object> longPress(int x, int y, int durationMs) {
            return RootHelper.inputLongPress(x, y, durationMs);
        }
        @Override public Map<String, Object> swipe(int x1, int y1, int x2, int y2, int durationMs) {
            return RootHelper.inputSwipe(x1, y1, x2, y2, durationMs);
        }
        @Override public Map<String, Object> text(String text) { return RootHelper.inputText(text); }
        @Override public Map<String, Object> key(int linuxKeycode) { return RootHelper.inputKey(linuxKeycode); }
    }

    private static final class ActionFailure extends Exception {
        ActionFailure(String code) { super(code); }
    }

    static final class UiActions {
        private final ActionBackend backend;
        private final long end;
        private final CountDownLatch done;
        private final Random random;

        UiActions(ActionBackend backend, long end, CountDownLatch done, Random random) {
            this.backend = backend;
            this.end = end;
            this.done = done;
            this.random = random;
        }

        Map<String, Object> perform(JSONObject request) throws Exception {
            String op = requireString(request, "op");
            if ("scroll".equals(op)) return scroll(requireString(request, "direction"));
            UiSelector selector = new UiSelector(request.optJSONObject("selector"));
            switch (op) {
                case "waitFor": {
                    int timeoutMs = optionalInt(request, "timeoutMs", 5000, 0, MAX_JOB_TIMEOUT_MS);
                    return map("ok", true, "node", waitFor(selector, timeoutMs));
                }
                case "find": return map("ok", true, "node", find(selector, end));
                case "exists": return map("ok", true, "exists", find(selector, end) != null);
                case "tap": return touch(selector, op, 0, null);
                case "longPress": return touch(selector, op,
                        optionalInt(request, "durationMs", 600, 200, 15000), null);
                case "inputText": return touch(selector, op, 0, requireString(request, "text"));
                default: throw new IllegalArgumentException();
            }
        }

        Map<String, Object> key(String name) throws Exception {
            int code;
            switch (name.toLowerCase(Locale.ROOT)) {
                case "power": code = 116; break;
                case "volumeup": case "volume-up": code = 115; break;
                case "volumedown": case "volume-down": code = 114; break;
                case "back": code = 158; break;
                case "home": code = 172; break;
                case "appswitch": case "app-switch": code = 580; break;
                case "enter": code = 28; break;
                case "backspace": code = 14; break;
                default: throw new IllegalArgumentException();
            }
            checkAlive();
            return backend.key(code);
        }

        private JSONObject waitFor(UiSelector selector, int timeoutMs) throws Exception {
            long until = timeoutMs == 0 ? end : Math.min(end, deadline(timeoutMs));
            do {
                JSONObject match;
                try {
                    match = find(selector, until);
                } catch (TimeoutException timeout) {
                    // A wait's own deadline means no match was observed. Capture failures
                    // before that deadline and expiry of the whole task remain errors.
                    if (until == end || until - System.nanoTime() > TimeUnit.MILLISECONDS.toNanos(2)) {
                        throw timeout;
                    }
                    checkAlive();
                    return null;
                }
                if (match != null || timeoutMs == 0) return match;
                long delay = Math.min(TimeUnit.MILLISECONDS.toNanos(250), until - System.nanoTime());
                if (delay <= 0) break;
                if (done.await(delay, TimeUnit.NANOSECONDS)) throw new InterruptedException();
            } while (System.nanoTime() < until);
            checkAlive();
            return null;
        }

        private JSONObject find(UiSelector selector, long until) throws Exception {
            UiHierarchyInspector.Snapshot snapshot = hierarchy(until);
            return selector.match(snapshot.json.optJSONObject("root"));
        }

        private Map<String, Object> touch(UiSelector selector, String op, int durationMs, String text)
                throws Exception {
            UiHierarchyInspector.Snapshot snapshot = hierarchy(end);
            JSONObject node = selector.match(snapshot.json.optJSONObject("root"));
            if (node == null) throw new ActionFailure("ui_node_not_found");
            if (!node.optBoolean("enabled")) throw new ActionFailure("ui_node_disabled");
            if (text != null && !node.optBoolean("editable")) throw new ActionFailure("ui_node_not_editable");
            int[] point;
            try {
                point = UiSelector.center(node, 0, 0, snapshot.json.getInt("width"),
                        snapshot.json.getInt("height"), random);
            } catch (IllegalArgumentException invisible) {
                throw new ActionFailure("ui_node_not_visible");
            }
            int[] driver = snapshot.driverPoint(point[0], point[1]);
            checkAlive();
            if ("longPress".equals(op)) return backend.longPress(driver[0], driver[1], durationMs);
            Map<String, Object> focused = backend.tap(driver[0], driver[1]);
            if (text == null || !Boolean.TRUE.equals(focused.get("ok"))) return focused;
            checkAlive();
            return backend.text(text);
        }

        private Map<String, Object> scroll(String direction) throws Exception {
            boolean vertical = "down".equals(direction) || "up".equals(direction);
            if (!vertical && !"left".equals(direction) && !"right".equals(direction)) {
                throw new IllegalArgumentException();
            }
            UiHierarchyInspector.Snapshot snapshot = hierarchy(end);
            int width = snapshot.json.getInt("width");
            int height = snapshot.json.getInt("height");
            int[] region = scrollRegion(snapshot.json.optJSONObject("root"), width, height);
            if (region == null) region = new int[]{0, 0, width, height};
            int left = region[0], top = region[1];
            int w = region[2] - left, h = region[3] - top;
            int x1 = vertical ? UiSelector.centerAxis(left, region[2], random) : left + w / 5;
            int y1 = vertical ? top + h / 5 : UiSelector.centerAxis(top, region[3], random);
            int x2 = vertical ? x1 : region[2] - 1 - w / 5;
            int y2 = vertical ? region[3] - 1 - h / 5 : y1;
            if (x1 == x2 && y1 == y2) throw new ActionFailure("ui_node_not_visible");
            int[] first = snapshot.driverPoint(x1, y1);
            int[] second = snapshot.driverPoint(x2, y2);
            boolean reverse = "down".equals(direction) || "right".equals(direction);
            int[] start = reverse ? second : first, finish = reverse ? first : second;
            checkAlive();
            return backend.swipe(start[0], start[1], finish[0], finish[1], 350);
        }

        private static int[] scrollRegion(JSONObject node, int width, int height) {
            if (node == null) return null;
            JSONArray bounds = node.optJSONArray("bounds");
            if (node.optBoolean("scrollable") && node.optBoolean("enabled") && bounds != null) {
                int left = Math.max(0, bounds.optInt(0)), top = Math.max(0, bounds.optInt(1));
                int right = Math.min(width, bounds.optInt(2)), bottom = Math.min(height, bounds.optInt(3));
                if (right - left > 1 && bottom - top > 1) return new int[]{left, top, right, bottom};
            }
            JSONArray children = node.optJSONArray("children");
            if (children != null) {
                for (int i = 0; i < children.length(); i++) {
                    int[] region = scrollRegion(children.optJSONObject(i), width, height);
                    if (region != null) return region;
                }
            }
            return null;
        }

        private UiHierarchyInspector.Snapshot hierarchy(long until) throws Exception {
            checkAlive();
            long remaining = until - System.nanoTime();
            if (remaining <= 0) throw new TimeoutException();
            return backend.hierarchy(Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining)));
        }

        private void checkAlive() throws InterruptedException, TimeoutException {
            if (Thread.currentThread().isInterrupted() || done.getCount() == 0) {
                throw new InterruptedException();
            }
            if (end - System.nanoTime() <= 0) throw new TimeoutException();
        }
    }

    static final class Bridge {
        final CountDownLatch done = new CountDownLatch(1);
        final RootHelper.ConnectionHandle connection = RootHelper.newConnectionHandle();
        private final UiActions actions;
        private final long end;
        private final boolean allowPrivileged;
        private final StepSink progress;
        private final List<Object> steps = new ArrayList<>();
        private final Map<String, Object> result = new LinkedHashMap<>();
        private int stepChars;

        Bridge(Context context, long end, boolean allowPrivileged, StepSink progress) {
            this.end = end;
            this.allowPrivileged = allowPrivileged;
            this.progress = progress;
            actions = new UiActions(new DaemonActionBackend(context, connection), end, done, new Random());
        }

        boolean finished() { return done.getCount() == 0; }

        synchronized void fail(String error) {
            if (finished()) return;
            result.put("ok", false);
            result.put("error", error);
            done.countDown();
        }

        synchronized Map<String, Object> snapshot() {
            Map<String, Object> out = new LinkedHashMap<>(result);
            if (progress == null) out.put("steps", new ArrayList<>(steps));
            return out;
        }

        @JavascriptInterface public synchronized void complete(String value) {
            if (finished()) return;
            if (value == null || value.length() > MAX_RESULT_CHARS) {
                fail("automation_result_invalid");
                return;
            }
            try {
                JSONObject completion = new JSONObject(JsonRequest.parseObject(value, true));
                boolean ok = completion.getBoolean("ok");
                result.put("ok", ok);
                result.put("result", completion.opt("result"));
                if (!ok) result.put("error", "automation_script_failed");
                done.countDown();
            } catch (JSONException | JsonRequest.InvalidRequest invalid) {
                fail("automation_result_invalid");
            }
        }

        private String step(String op, Callable<Map<String, Object>> action) {
            if (finished()) return "{\"ok\":false,\"error\":\"automation_finished\"}";
            Map<String, Object> value;
            try (RootHelper.ConnectionScope ignored = RootHelper.bindConnectionHandle(connection)) {
                long left = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime());
                if (left <= 0) throw new TimeoutException();
                // RootHelper caps a single RPC at 230s. Install the job deadline only
                // once it is closer than that cap, not at the start of a 30-minute job.
                if (left <= 230000) connection.setTimeoutCapMs((int) left);
                value = action.call();
            } catch (ActionFailure | UiHierarchyInspector.Failure failure) {
                value = error(failure.getMessage());
            } catch (InterruptedException cancelled) {
                value = error("automation_cancelled");
            } catch (TimeoutException timeout) {
                value = error("automation_timeout");
            } catch (Exception failure) {
                value = error("automation_action_failed");
            }
            String json = Json.stringify(value);
            synchronized (this) {
                if (!finished()) {
                    boolean ok = Boolean.TRUE.equals(value.get("ok"));
                    if (progress != null) progress.step(op, ok);
                    else if (steps.size() < MAX_JOB_STEPS && json.length() <= MAX_SYNC_STEP_CHARS - stepChars) {
                        steps.add(value);
                        stepChars += json.length();
                    }
                    if (!ok) {
                        Object code = value.get("error");
                        fail(code instanceof String && ((String) code).matches("(?:ui_|automation_)[a-z_]+")
                                ? (String) code : "automation_action_failed");
                    }
                }
            }
            return json;
        }

        private String privilegedStep(String op, Callable<Map<String, Object>> action) {
            return step(op, () -> {
                if (!allowPrivileged) throw new ActionFailure("automation_privilege_required");
                return action.call();
            });
        }

        @JavascriptInterface public String tap(int x, int y) { return step("tap", () -> RootHelper.inputTap(x, y)); }
        @JavascriptInterface public String swipe(int x1, int y1, int x2, int y2, int ms) {
            return step("swipe", () -> RootHelper.inputSwipe(x1, y1, x2, y2, ms));
        }
        @JavascriptInterface public String sleep(int ms) {
            return step("sleep", () -> {
                if (ms < 0) throw new IllegalArgumentException();
                if (done.await(ms, TimeUnit.MILLISECONDS)) throw new InterruptedException();
                return map("ok", true, "sleepMs", ms);
            });
        }
        @JavascriptInterface public String shell(String command) {
            return privilegedStep("shell", () -> RootHelper.exec(command));
        }
        @JavascriptInterface public String launch(String component) {
            return step("launch", () -> RootHelper.launchComponent(component));
        }
        @JavascriptInterface public String install(String path) {
            return privilegedStep("install", () -> RootHelper.installApk(path));
        }
        @JavascriptInterface public String uninstall(String name) {
            return privilegedStep("uninstall", () -> RootHelper.uninstallPackage(name));
        }
        @JavascriptInterface public String set(String field, String value) {
            return privilegedStep("set", () -> DeviceProfileManager.setField(field, value));
        }
        @JavascriptInterface public String uiAction(String json) {
            JSONObject request;
            try {
                request = new JSONObject(JsonRequest.parseObject(json, true));
            } catch (JsonRequest.InvalidRequest invalid) {
                return step("ui", () -> error("invalid_request"));
            }
            String op = request.optString("op");
            return step(op.matches("find|waitFor|exists|tap|longPress|inputText|scroll") ? "ui." + op : "ui",
                    () -> actions.perform(request));
        }
        @JavascriptInterface public String key(String name) {
            return step("device.key", () -> actions.key(name));
        }
    }

    interface StepSink { void step(String op, boolean ok); }
    interface JobRunner { Map<String, Object> run(long deadline, StepSink progress) throws Exception; }

    static final class Jobs {
        private static final int MAX_RUNNING = 4;
        private static final int MAX_COMPLETED = 32;
        private final ExecutorService workers = Executors.newFixedThreadPool(MAX_RUNNING, task -> {
            Thread thread = new Thread(task, "xenoid-automation");
            thread.setDaemon(true);
            return thread;
        });
        private final Map<String, Job> running = new LinkedHashMap<>();
        private final Map<String, Job> completed = new LinkedHashMap<>(MAX_COMPLETED, 0.75f, true);

        synchronized Map<String, Object> start(String name, long timeoutMs, boolean privileged,
                JobRunner runner) {
            if (name == null || name.trim().isEmpty() || name.length() > 128
                    || timeoutMs < 1000 || timeoutMs > MAX_JOB_TIMEOUT_MS) {
                return error("invalid_request");
            }
            if (running.size() >= MAX_RUNNING) return error("automation_busy");
            Job job = new Job(name, timeoutMs, privileged);
            running.put(job.id, job);
            workers.execute(() -> execute(job, runner));
            return job.summary();
        }

        synchronized Map<String, Object> status(String id, boolean includePrivileged) {
            Job job = lookup(id, includePrivileged);
            return job == null ? error("automation_job_not_found") : job.summary();
        }

        synchronized Map<String, Object> cancel(String id, boolean includePrivileged) {
            Job job = lookup(id, includePrivileged);
            if (job == null) return error("automation_job_not_found");
            if ("running".equals(job.state)) {
                job.finish("cancelled", "automation_cancelled", null);
                if (job.thread != null) job.thread.interrupt();
            }
            return job.summary();
        }

        synchronized List<Map<String, Object>> list(boolean includePrivileged) {
            List<Map<String, Object>> jobs = new ArrayList<>(running.size() + completed.size());
            for (Job job : running.values()) {
                if (includePrivileged || !job.privileged) jobs.add(job.summary());
            }
            for (Job job : completed.values()) {
                if (includePrivileged || !job.privileged) jobs.add(job.summary());
            }
            return jobs;
        }

        private Job lookup(String id, boolean includePrivileged) {
            Job job = running.get(id);
            if (job == null) job = completed.get(id);
            return job != null && (includePrivileged || !job.privileged) ? job : null;
        }

        private void execute(Job job, JobRunner runner) {
            synchronized (this) {
                if ("cancelled".equals(job.state)) {
                    retain(job);
                    return;
                }
                job.thread = Thread.currentThread();
            }
            Map<String, Object> result = error("automation_script_failed");
            try {
                if (job.deadline - System.nanoTime() <= 0) throw new TimeoutException();
                result = runner.run(job.deadline, (op, ok) -> record(job, op, ok));
            } catch (InterruptedException cancelled) {
                Thread.currentThread().interrupt();
                result = error("automation_cancelled");
            } catch (TimeoutException timedOut) {
                result = error("automation_timeout");
            } catch (Exception failure) {
                // Do not expose exceptions or script text in job summaries.
            } finally {
                synchronized (this) {
                    job.thread = null;
                    if ("running".equals(job.state)) {
                        if (Boolean.TRUE.equals(result.get("ok"))) {
                            job.finish("succeeded", null, result.get("result"));
                        } else {
                            String code = String.valueOf(result.get("error"));
                            String state = "automation_timeout".equals(code) ? "timed_out"
                                    : "automation_cancelled".equals(code) ? "cancelled" : "failed";
                            job.finish(state, code, null);
                        }
                    }
                    retain(job);
                }
            }
        }

        private synchronized void record(Job job, String op, boolean ok) {
            if (!"running".equals(job.state)) return;
            if (job.steps.size() == MAX_JOB_STEPS) job.steps.removeFirst();
            job.steps.addLast(map("index", job.stepsCompleted++, "op", op, "ok", ok));
        }

        private void retain(Job job) {
            running.remove(job.id);
            completed.put(job.id, job);
            if (completed.size() > MAX_COMPLETED) completed.remove(completed.keySet().iterator().next());
        }
    }

    private static final class Job {
        final String id = UUID.randomUUID().toString().replace("-", "");
        final String name;
        final long timeoutMs;
        final long createdAt = System.currentTimeMillis();
        final long deadline;
        final boolean privileged;
        final Deque<Map<String, Object>> steps = new ArrayDeque<>();
        long finishedAt;
        int stepsCompleted;
        String state = "running";
        String error;
        Object result;
        Thread thread;

        Job(String name, long timeoutMs, boolean privileged) {
            this.name = name;
            this.timeoutMs = timeoutMs;
            this.privileged = privileged;
            deadline = deadline(timeoutMs);
        }

        void finish(String state, String error, Object result) {
            this.state = state;
            this.error = error;
            this.result = result;
            finishedAt = System.currentTimeMillis();
        }

        Map<String, Object> summary() {
            Map<String, Object> value = map("ok", true, "jobId", id, "name", name, "status", state,
                    "createdAtMs", createdAt, "timeoutMs", timeoutMs, "stepsCompleted", stepsCompleted,
                    "steps", new ArrayList<>(steps));
            if (!"running".equals(state)) {
                value.put("finishedAtMs", finishedAt);
                if (error == null) value.put("result", result);
                else value.put("error", error);
            }
            return value;
        }
    }

    private static long deadline(long timeoutMs) {
        return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
    }

    private static int optionalInt(JSONObject request, String key, int defaultValue, int min, int max) {
        int value = request.has(key) ? UiSelector.integer(request.opt(key)) : defaultValue;
        if (value < min || value > max) throw new IllegalArgumentException();
        return value;
    }

    private static String requireString(JSONObject request, String key) {
        Object value = request.opt(key);
        if (!(value instanceof String) || ((String) value).isEmpty()) throw new IllegalArgumentException();
        return (String) value;
    }

    private static Map<String, Object> error(String code) { return map("ok", false, "error", code); }

    private static Map<String, Object> map(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) result.put((String) pairs[i], pairs[i + 1]);
        return result;
    }
}
