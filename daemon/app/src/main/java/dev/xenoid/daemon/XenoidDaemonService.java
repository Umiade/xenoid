package dev.xenoid.daemon;

import android.app.*;
import android.content.*;
import android.content.pm.ServiceInfo;
import android.os.*;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import org.json.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import dev.xenoid.daemon.DaemonHttpServer.Response;

public class XenoidDaemonService extends Service {
    private static final int MAX_DEFAULT_BODY_BYTES = 2 * 1024 * 1024;
    private static final int MAX_AGENT_BODY_BYTES = 96 * 1024;
    private static final int TELEMETRY_INTERVAL_SECONDS = 30;
    private static final int TELEMETRY_TIMEOUT_MS = 5000;
    // Android 13 IBatteryPropertiesRegistrar.scheduleUpdate is transaction 2.
    // Poll the HAL without freezing battery values or restarting the service.
    private static final String TELEMETRY_REFRESH =
            "/system/bin/xenoid-overlay-helper refresh-telemetry"
                    + " && /system/bin/service call batteryproperties 2 >/dev/null";
    private final RootHelper.ConnectionHandle telemetryConnection = RootHelper.newConnectionHandle();
    private final ScheduledExecutorService telemetryTicker =
            Executors.newSingleThreadScheduledExecutor(task -> {
                Thread thread = new Thread(task, "xenoid-telemetry");
                thread.setDaemon(true);
                return thread;
            });
    private volatile Thread initializerThread;
    private volatile DaemonHttpServer server;
    private boolean destroyed;
    private volatile CameraMediaManager cameraMediaManager;
    private volatile ProxyManager proxyManager;
    private volatile ProxyAgentChannel proxyAgentChannel;
    private volatile LocationIdentityManager locationIdentityManager;
    private volatile KeyboxManager keyboxManager;
    private volatile GoogleIdentityManager googleIdentityManager;
    private volatile BootstrapCoordinator bootstrapCoordinator;
    private volatile StreamerBridge streamerBridge;
    public IBinder onBind(Intent intent) { return null; }
    public int onStartCommand(Intent intent, int flags, int startId) { enterForeground(); startServer(); return START_STICKY; }
    private final Object runtimeReplayLock = new Object();
    private volatile boolean runtimeProfileReplayed;
    private volatile Thread replayThread;

    private boolean replayRuntimeProfileOnce() {
        if (runtimeProfileReplayed) return true;
        synchronized (runtimeReplayLock) {
            if (runtimeProfileReplayed) return true;
            Map<String, Object> display =
                    DeviceProfileManager.reapplyDisplayFromEffectiveProfile();
            Map<String, Object> identity =
                    DeviceProfileManager.reapplyRuntimeIdentityFromStagedProfile();
            boolean displayDone = display != null
                    && Boolean.TRUE.equals(display.get("ok"));
            boolean identityDone = identity != null
                    && Boolean.TRUE.equals(identity.get("ok"));
            if (displayDone && identityDone) {
                if (!display.containsKey("skipped")) {
                    runtimeProfileReplayed = true;
                }
                return true;
            }
            return false;
        }
    }

    {
        // wm overrides and net.hostname are runtime state lost on container
        // restart. Replay each instance's staged values after rootd returns.
        Thread reapply = new Thread(() -> {
            for (int attempt = 0; attempt < 30 && !destroyed; attempt++) {
                try {
                    if (replayRuntimeProfileOnce()) {
                        android.util.Log.i(
                                "XenoidRuntime",
                                "runtime profile replayed on attempt " + attempt);
                        return;
                    }
                } catch (Throwable ignored) {
                }
                try {
                    Thread.sleep(3000L);
                } catch (InterruptedException interrupted) {
                    return;
                }
            }
            if (!destroyed) {
                android.util.Log.w(
                        "XenoidRuntime", "runtime profile replay gave up: rootd unavailable");
            }
        }, "xenoid-runtime-reapply");
        reapply.setDaemon(true);
        replayThread = reapply;
        reapply.start();
    }
    public void onDestroy() {
        DaemonHttpServer listener;
        Thread initializer;
        synchronized (this) {
            destroyed = true;
            listener = server;
            initializer = initializerThread;
        }
        Thread replay = replayThread;
        if (replay != null) replay.interrupt();
        telemetryConnection.cancel();
        telemetryTicker.shutdownNow();
        if (listener != null) listener.close();
        NativeInputChannel.close();
        StreamerBridge streamer = streamerBridge;
        if (streamer != null) streamer.close();
        BootstrapCoordinator coordinator = bootstrapCoordinator;
        if (coordinator != null) coordinator.close();
        ProxyAgentChannel channel = proxyAgentChannel;
        if (channel != null) channel.close();
        ProxyManager manager = proxyManager;
        GoogleIdentityManager googleIdentity = googleIdentityManager;
        if (googleIdentity != null) googleIdentity.close();
        if (manager != null) manager.close();
        if (initializer != null) initializer.interrupt();
        super.onDestroy();
    }
    private void enterForeground() {
        String channelId = "system-connectivity";
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        nm.createNotificationChannel(new NotificationChannel(channelId, "System connectivity service", NotificationManager.IMPORTANCE_MIN));
        Intent settingsIntent = new Intent(this, MainActivity.class)
                .setAction("dev.xenoid.daemon.action.OPEN_CAMERA_SETTINGS")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent settingsPendingIntent = PendingIntent.getActivity(
                this, 18766, settingsIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification notification = new Notification.Builder(this, channelId)
                .setSmallIcon(android.graphics.drawable.Icon.createWithResource(
                        "android", android.R.drawable.stat_sys_download_done))
                .setContentTitle("System Connectivity Service")
                .setContentText("Background service active")
                .setContentIntent(settingsPendingIntent)
                .setOngoing(true)
                .build();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(18765, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(18765, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_NONE);
        } else {
            startForeground(18765, notification);
        }
    }
    private synchronized void startServer() {
        if (initializerThread != null || destroyed) return;
        Thread initializer = new Thread(this::initializeServer, "xenoid-http-initialize");
        initializer.setDaemon(true);
        initializerThread = initializer;
        initializer.start();
    }

    private void refreshTelemetry() {
        try {
            Map<String, Object> result = RootHelper.exec(
                    TELEMETRY_REFRESH, TELEMETRY_TIMEOUT_MS, telemetryConnection);
            if (Boolean.TRUE.equals(result.get("rootdReachable"))
                    && Boolean.FALSE.equals(result.get("ok"))
                    && !telemetryConnection.isCancelled()) {
                android.util.Log.w("XenoidRuntime", "virtual telemetry refresh failed");
            }
        } catch (Throwable ignored) {
            if (!telemetryConnection.isCancelled()) {
                android.util.Log.w("XenoidRuntime", "virtual telemetry refresh failed");
            }
        }
    }

    private void initializeServer() {
        ServerSocket listener = null;
        DaemonHttpServer transport = null;
        BootstrapCoordinator coordinator = null;
        try {
            String controlToken = loadOrCreateTokenStrict();
            token = controlToken;
            RootHelper.setRootdToken(controlToken);
            NativeInputChannel.configure(getApplicationInfo().sourceDir, android.os.Process.myUid());
            coordinator = new BootstrapCoordinator(this, CloneAdoptionManager.adopt(this));
            bootstrapCoordinator = coordinator;

            listener = new ServerSocket(18765, 50, InetAddress.getByName("127.0.0.1"));
            streamerBridge = new StreamerBridge(getNoBackupFilesDir());
            transport = new DaemonHttpServer(listener, new DaemonHttpServer.Router() {
                @Override public boolean authorized(String path, String controlToken, String agentToken) {
                    ProxyAgentChannel channel = proxyAgentChannel;
                    return "/proxy/agent".equals(path)
                            ? controlToken == null && channel != null
                            && channel.authorizedAgentToken(agentToken)
                            : XenoidDaemonService.this.authorized(controlToken, path);
                }

                @Override public int bodyLimit(String method, String path) {
                    return XenoidDaemonService.bodyLimit(method, path);
                }

                @Override public Response dispatch(String method, String path, String body, int rootBudgetMs) {
                    return XenoidDaemonService.this.dispatch(method, path, body, rootBudgetMs);
                }

                @Override public void stream(java.net.Socket client, String body) throws IOException {
                    StreamerBridge streamer = streamerBridge;
                    if (streamer == null) throw new IOException("streamer_unavailable");
                    streamer.stream(client, body);
                }

                @Override public void input(java.net.Socket client) throws IOException {
                    NativeInputChannel.stream(client);
                }
            });
            synchronized (this) {
                if (destroyed || Thread.currentThread().isInterrupted()) {
                    transport.close();
                    coordinator.close();
                    return;
                }
                server = transport;
                transport.start();
                telemetryTicker.scheduleWithFixedDelay(this::refreshTelemetry,
                        TELEMETRY_INTERVAL_SECONDS, TELEMETRY_INTERVAL_SECONDS, TimeUnit.SECONDS);
            }
            android.util.Log.i("xenoid-daemon", "listening on 18765");

            String keyboxError = null;
            try {
                keyboxManager = new KeyboxManager(this);
            } catch (Throwable ignored) {
                keyboxError = "keybox_unavailable";
                android.util.Log.e("xenoid-daemon", "keybox manager initialization failed");
            }

            String locationError = null;
            try {
                locationIdentityManager = new LocationIdentityManager(this);
            } catch (Throwable ignored) {
                locationError = "location_unavailable";
                android.util.Log.e("xenoid-daemon", "location identity initialization failed");
            }
            try {
                googleIdentityManager = new GoogleIdentityManager(this);
            } catch (Throwable ignored) {
                android.util.Log.e("xenoid-daemon", "Google identity initialization failed");
            }


            String cameraError = null;
            try {
                cameraMediaManager = CameraMediaManager.get(this);
            } catch (Throwable ignored) {
                cameraError = "camera_unavailable";
                android.util.Log.e("xenoid-daemon", "camera manager initialization failed");
            }
            if (destroyed) return;
            coordinator.installComponents(
                    keyboxManager, keyboxError,
                    locationIdentityManager, locationError,
                    cameraMediaManager, cameraError,
                    this::publishProxy);
        } catch(Exception ignored) {
            if (transport != null) transport.close();
            StreamerBridge streamer = streamerBridge;
            if (streamer != null) streamer.close();
            try { if (listener != null) listener.close(); } catch (Exception closeIgnored) { }
            if (coordinator != null) coordinator.close();
            synchronized (this) {
                if (initializerThread == Thread.currentThread()) {
                    initializerThread = null;
                }
            }
            android.util.Log.e("xenoid-daemon", "control listener initialization failed");
        }
    }

    private synchronized boolean publishProxy(ProxyManager manager, ProxyAgentChannel channel) {
        if (destroyed) {
            if (channel != null) channel.close();
            if (manager != null) manager.close();
            return false;
        }
        ProxyAgentChannel previousChannel = proxyAgentChannel;
        ProxyManager previousManager = proxyManager;
        proxyManager = manager;
        proxyAgentChannel = channel;
        if (previousChannel != null && previousChannel != channel) previousChannel.close();
        if (previousManager != null && previousManager != manager) previousManager.close();
        return true;
    }

    // The only durable control credential is this app-private, strictly validated file.
    private String token;

    private synchronized String loadOrCreateTokenStrict() throws Exception {
        File file = new File(getFilesDir(), "daemon.token");
        try {
            return readStrictToken(file);
        } catch (android.system.ErrnoException missing) {
            if (missing.errno != OsConstants.ENOENT) throw missing;
        } catch (InvalidToken invalid) {
            Os.remove(file.getAbsolutePath());
            syncDirectory(file.getParentFile());
        }

        byte[] random = new byte[16];
        byte[] encoded = new byte[32];
        new SecureRandom().nextBytes(random);
        final byte[] digits = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        for (int index = 0; index < random.length; index++) {
            int value = random[index] & 0xff;
            encoded[index * 2] = digits[value >>> 4];
            encoded[index * 2 + 1] = digits[value & 0x0f];
        }
        File temporary = new File(file.getParentFile(),
                ".daemon.token." + UUID.randomUUID() + ".tmp");
        FileDescriptor descriptor = null;
        try {
            descriptor = Os.open(temporary.getAbsolutePath(), OsConstants.O_WRONLY
                    | OsConstants.O_CREAT | OsConstants.O_EXCL | OsConstants.O_NOFOLLOW, 0600);
            Os.fchmod(descriptor, 0600);
            try (FileOutputStream output = new FileOutputStream(descriptor)) {
                output.write(encoded);
                output.flush();
                output.getFD().sync();
            }
            if (descriptor != null && descriptor.valid()) {
                try { Os.close(descriptor); } catch (Throwable ignored) { }
            }
            descriptor = null;
            Os.rename(temporary.getAbsolutePath(), file.getAbsolutePath());
            syncDirectory(file.getParentFile());
            return readStrictToken(file);
        } finally {
            Arrays.fill(random, (byte) 0);
            Arrays.fill(encoded, (byte) 0);
            if (descriptor != null && descriptor.valid()) {
                try { Os.close(descriptor); } catch (Throwable ignored) { }
            }
            try { Os.remove(temporary.getAbsolutePath()); } catch (Throwable ignored) { }
        }
    }

    private static String readStrictToken(File file) throws Exception {
        StructStat initial = Os.lstat(file.getAbsolutePath());
        if (!validTokenStat(initial)) throw new InvalidToken();
        FileDescriptor descriptor = Os.open(file.getAbsolutePath(),
                OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
        byte[] bytes = new byte[32];
        try (FileInputStream input = new FileInputStream(descriptor)) {
            StructStat opened = Os.fstat(input.getFD());
            if (!validTokenStat(opened)
                    || opened.st_dev != initial.st_dev || opened.st_ino != initial.st_ino) {
                throw new InvalidToken();
            }
            int offset = 0;
            while (offset < bytes.length) {
                int count = input.read(bytes, offset, bytes.length - offset);
                if (count <= 0) throw new InvalidToken();
                offset += count;
            }
            if (input.read() != -1) throw new InvalidToken();
            for (byte value : bytes) {
                if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f'))) {
                    throw new InvalidToken();
                }
            }
            return new String(bytes, StandardCharsets.US_ASCII);
        } finally {
            Arrays.fill(bytes, (byte) 0);
            if (descriptor != null && descriptor.valid()) {
                try { Os.close(descriptor); } catch (Throwable ignored) { }
            }
        }
    }

    private static boolean validTokenStat(StructStat stat) {
        return (stat.st_mode & OsConstants.S_IFMT) == OsConstants.S_IFREG
                && (stat.st_mode & 07777) == 0600
                && stat.st_uid == android.os.Process.myUid()
                && stat.st_nlink == 1 && stat.st_size == 32;
    }

    private static void syncDirectory(File directory) throws Exception {
        FileDescriptor descriptor = Os.open(directory.getAbsolutePath(),
                OsConstants.O_RDONLY | OsConstants.O_NOFOLLOW, 0);
        try {
            StructStat metadata = Os.fstat(descriptor);
            if ((metadata.st_mode & OsConstants.S_IFMT) != OsConstants.S_IFDIR
                    || metadata.st_uid != android.os.Process.myUid()) throw new Exception();
            Os.fsync(descriptor);
        } finally {
            Os.close(descriptor);
        }
    }

    private boolean authorized(String tokenHeader, String path) {
        if ("/health".equals(path) || "/bootstrap/transport".equals(path)) return true;
        String expectedToken = token;
        if (tokenHeader == null || expectedToken == null) return false;
        byte[] supplied = tokenHeader.getBytes(StandardCharsets.UTF_8);
        byte[] expected = expectedToken.getBytes(StandardCharsets.US_ASCII);
        try {
            return MessageDigest.isEqual(supplied, expected);
        } finally {
            Arrays.fill(supplied, (byte) 0);
            Arrays.fill(expected, (byte) 0);
        }
    }

    private static final class InvalidToken extends Exception { }
    private static int bodyLimit(String method, String path) {
        if ("/health".equals(path) || "/bootstrap/transport".equals(path)
                || "/bootstrap/status".equals(path)) return 0;
        if ("/bootstrap/reconcile".equals(path)) return "POST".equals(method) ? 512 : 0;
        if ("/bootstrap/cancel".equals(path)) return "POST".equals(method) ? 256 : 0;
        if (path.startsWith("/bootstrap/")) return 0;
        if ("/proxy/source".equals(path)) {
            return "POST".equals(method) ? ProxyManager.MAX_REQUEST_BODY_BYTES : 0;
        }
        if ("/proxy/agent".equals(path)) {
            return "POST".equals(method) ? MAX_AGENT_BODY_BYTES : 0;
        }
        if (path.startsWith("/proxy/")) {
            if (("/proxy/status".equals(path) || "/proxy/export".equals(path))
                    && "GET".equals(method)) return 0;
            return "POST".equals(method) ? 4096 : 0;
        }
        if (path.startsWith("/location/")) {
            if ("/location/status".equals(path) && "GET".equals(method)) return 0;
            return "POST".equals(method) ? 128 * 1024 : 0;
        }
        if (path.startsWith("/google-identity/")) return 256;
        if ("/inspect/status".equals(path)) return 0;
        if ("/stream/raw".equals(path) || "/screen/screenshot".equals(path)) return 4096;
        if ("/input/raw".equals(path)) return 0;
        if ("POST".equals(method) && "/keybox/status".equals(path)) return 0;
        if (path.startsWith("/keybox/")) return KeyboxManager.MAX_REQUEST_BODY_BYTES;
        if (path.startsWith("/camera/")) return 2048;
        return MAX_DEFAULT_BODY_BYTES;
    }


    private Response dispatch(String method, String path, String body, int rootBudgetMs) {
        if ("/bootstrap/transport".equals(path)) {
            if (!"GET".equals(method) || (body != null && !body.isEmpty())) {
                return bootstrapError(400, "invalid_request");
            }
            return new Response(200, map(
                    "ok", true,
                    "schema", "dev.xenoid.daemon-transport/v1",
                    "service", "xenoid-daemon",
                    "transportReady", true));
        }
        if (path.startsWith("/bootstrap/")) {
            BootstrapCoordinator coordinator = bootstrapCoordinator;
            if (coordinator == null) return bootstrapError(409, "bootstrap_unavailable");
            BootstrapCoordinator.Response result;
            if ("/bootstrap/reconcile".equals(path)) {
                if (!"POST".equals(method)) return bootstrapError(400, "invalid_request");
                result = coordinator.reconcile(body);
                if (result.status >= 200 && result.status < 300 && !runtimeProfileReplayed) {
                    try {
                        if (replayRuntimeProfileOnce()) {
                            android.util.Log.i(
                                    "XenoidRuntime",
                                    "runtime profile replayed during bootstrap reconcile");
                        }
                    } catch (Throwable ignored) {
                    }
                }
            } else if ("/bootstrap/status".equals(path)) {
                if (!"GET".equals(method)) return bootstrapError(400, "invalid_request");
                result = coordinator.status(body);
            } else if ("/bootstrap/cancel".equals(path)) {
                if (!"POST".equals(method)) return bootstrapError(400, "invalid_request");
                result = coordinator.cancel(body);
            } else {
                return bootstrapError(400, "invalid_request");
            }
            return new Response(result.status, result.body);
        }
        if ("/inspect/status".equals(path)) {
            if (!"GET".equals(method) || (body != null && !body.isEmpty())) {
                return new Response(400, map("ok", false, "error", "invalid_request"));
            }
            return new Response(200, RootHelper.inspectionStatus());
        }
        if ("/screen/screenshot".equals(path)) {
            JsonRequest.requireMethod(method, "POST");
            StreamerBridge streamer = streamerBridge;
            if (streamer == null) return new Response(503, map("ok", false, "error", "streamer_unavailable"));
            return streamer.screenshot(body);
        }
        if (path.startsWith("/automation/jobs")) {
            if ("/automation/jobs".equals(path) && "GET".equals(method)) {
                if (body != null && !body.isEmpty()) throw new JsonRequest.InvalidRequest();
                return new Response(200, JsBridgeAutomationEngine.listJobs(false));
            }
            if ("/automation/jobs".equals(path) && "POST".equals(method)) {
                return new Response(200, route(method, path, body, rootBudgetMs));
            }
            if (!path.matches("/automation/jobs/[0-9a-f]{32}(?:/cancel)?")) {
                throw new JsonRequest.InvalidRequest();
            }
            String jobId = path.substring(17, 49);
            if (path.endsWith("/cancel")) {
                if (!"POST".equals(method) || (body != null && !body.isEmpty())) {
                    throw new JsonRequest.InvalidRequest();
                }
                return new Response(200, JsBridgeAutomationEngine.cancelJob(jobId, false));
            }
            if (!"GET".equals(method) || (body != null && !body.isEmpty())) {
                throw new JsonRequest.InvalidRequest();
            }
            return new Response(200, JsBridgeAutomationEngine.jobStatus(jobId, false));
        }
        return new Response(200, route(method, path, body, rootBudgetMs));
    }

    private static Response bootstrapError(int status, String code) {
        return new Response(status, map(
                "ok", false,
                "schema", BootstrapCoordinator.SCHEMA,
                "errorCode", code));
    }

    private Map<String,Object> route(String method, String path, String body, int rootBudgetMs) {
        try {
            if (path.equals("/health")) {
                requireReadOnly(method, body);
                KeyboxManager keybox = keyboxManager;
                ProxyManager proxy = proxyManager;
                BootstrapCoordinator coordinator = bootstrapCoordinator;
                if (cameraMediaManager == null || proxy == null
                        || proxyAgentChannel == null || locationIdentityManager == null
                        || keybox == null || coordinator == null
                        || !coordinator.aggregateBootstrapReady()
                        || !keybox.healthReady() || !proxy.healthReady()
                        || !locationIdentityManager.healthReady()
                        || !cameraMediaManager.healthReady()
                        || !rootHealthReady()) {
                    return map("ok", false, "service", "xenoid-daemon",
                            "version", BuildConfig.VERSION_NAME, "error", "service_not_ready");
                }
                return map("ok", true, "service", "xenoid-daemon", "version", BuildConfig.VERSION_NAME);
            }
            if (path.startsWith("/proxy/")) return routeProxy(method, path, body);
            if (path.startsWith("/location/")) return routeLocation(method, path, body);
            if (path.startsWith("/camera/")) return routeCamera(method, path, body);
            if (path.startsWith("/keybox/")) return routeKeybox(method, path, body, rootBudgetMs);
            if (path.startsWith("/google-identity/")) {
                return routeGoogleIdentity(method, path, body);
            }
            switch (path) {
                case "/root/status":
                    requireReadOnly(method, body);
                    return RootHelper.status();
                case "/root/exec":
                    return RootHelper.exec(post(method, body, "command").requireNonEmptyString("command"), rootBudgetMs);
                case "/profile/helper/status":
                    requireReadOnly(method, body);
                    return RootHelper.profileStatus();
                case "/profile/helper/env":
                    requireReadOnly(method, body);
                    return RootHelper.profileEnv();
                case "/profile/helper/dump":
                    requireReadOnly(method, body);
                    return RootHelper.profileDump();
                case "/fingerprint/collect": {
                    requireReadOnly(method, body);
                    Map<String, Object> result = FingerprintCollector.collect(this);
                    result.put("ok", true);
                    return result;
                }
                case "/fingerprint/apply": {
                    JsonRequest.requireMethod(method, "POST");
                    JsonRequest request = new JsonRequest(body)
                            .requireKeysWithOptional(
                                    new String[]{"profile", "regenerateUnique"},
                                    "validateOnly");
                    request.requireObject("profile");
                    boolean regenerateUnique = request.requireBoolean("regenerateUnique");
                    boolean validateOnly = request.optionalBoolean("validateOnly", false);
                    return DeviceProfileManager.apply(this, body, regenerateUnique, validateOnly);
                }
                case "/fingerprint/set": {
                    JsonRequest request = post(method, body, "field", "value");
                    return DeviceProfileManager.setField(request.requireNonEmptyString("field"),
                            request.requireScalarString("value"));
                }
                case "/automation/run": {
                    JsonRequest request = post(method, body, "name", "language", "script");
                    if (!"js".equals(request.requireNonEmptyString("language"))) {
                        throw new JsonRequest.InvalidRequest();
                    }
                    request.requireNonEmptyString("script");
                    return JsBridgeAutomationEngine.run(this, request.requireNonEmptyString("name"), body);
                }
                case "/automation/jobs": {
                    JsonRequest request = post(method, body, "name", "script", "timeoutMs");
                    return JsBridgeAutomationEngine.startJob(this,
                            request.requireNonEmptyString("name"),
                            request.requireNonEmptyString("script"),
                            request.requireInt("timeoutMs"), false);
                }
                case "/ui/hierarchy":
                    requireReadOnly(method, body);
                    return UiHierarchyInspector.snapshot(this);
                case "/ui/action": {
                    JsonRequest request = post(method, body);
                    return JsBridgeAutomationEngine.uiAction(this,
                            new JSONObject(JsonRequest.parseObject(body, true)));
                }
                case "/frida/start": {
                    int port = post(method, body, "port").requireInt("port");
                    if (port < 1 || port > 65535) throw new JsonRequest.InvalidRequest();
                    return RootHelper.startFrida(port);
                }
                case "/frida/stop":
                    JsonRequest.requireMethod(method, "POST");
                    JsonRequest.requireEmptyBody(body);
                    return RootHelper.stopFrida();
                case "/frida/status":
                    requireReadOnly(method, body);
                    return RootHelper.fridaStatus();
                case "/input/tap": {
                    JsonRequest request = post(method, body, "x", "y");
                    return RootHelper.inputTap(request.requireInt("x"), request.requireInt("y"));
                }
                case "/input/swipe": {
                    JsonRequest request = post(method, body, "x1", "y1", "x2", "y2", "durationMs");
                    return RootHelper.inputSwipe(request.requireInt("x1"), request.requireInt("y1"),
                            request.requireInt("x2"), request.requireInt("y2"), request.requireInt("durationMs"));
                }
                case "/input/key": {
                    JsonRequest request = post(method, body, "keyCode");
                    return RootHelper.inputKey(request.requireInt("keyCode"));
                }
                case "/input/pointer": {
                    JsonRequest request = post(method, body);
                    String kind = request.requireNonEmptyString("kind");
                    int slot = request.requireInt("slot");
                    if (slot < 0 || slot >= 10 || (!kind.equals("down") && !kind.equals("move") && !kind.equals("up"))) {
                        throw new JsonRequest.InvalidRequest();
                    }
                    if (kind.equals("up")) {
                        request.requireKeys("kind", "slot");
                        return RootHelper.inputPointer(kind, slot, 0, 0, 0);
                    }
                    request.requireKeys("kind", "slot", "x", "y", "pressure");
                    int x = request.requireInt("x");
                    int y = request.requireInt("y");
                    int pressure = request.requireInt("pressure");
                    if (x < 0 || x >= 1440 || y < 0 || y >= 3120 || pressure < 1 || pressure > 100) {
                        throw new JsonRequest.InvalidRequest();
                    }
                    return RootHelper.inputPointer(kind, slot, x, y, pressure);
                }
                case "/input/text": {
                    JsonRequest request = post(method, body, "text");
                    return RootHelper.inputText(request.requireNonEmptyString("text"));
                }
                case "/input/gesture": {
                    JsonRequest request = post(method, body, "kind", "durationMs");
                    String kind = request.requireNonEmptyString("kind");
                    int durationMs = request.requireInt("durationMs");
                    if ("longpress".equals(kind)) {
                        request.requireKeys("kind", "durationMs", "x", "y");
                        return RootHelper.inputLongPress(request.requireInt("x"),
                                request.requireInt("y"), durationMs);
                    }
                    if ("pinch".equals(kind)) {
                        request.requireKeys("kind", "durationMs", "cx", "cy", "startRadius", "endRadius");
                        return RootHelper.inputPinch(request.requireInt("cx"),
                                request.requireInt("cy"), request.requireInt("startRadius"),
                                request.requireInt("endRadius"), durationMs);
                    }
                    throw new JsonRequest.InvalidRequest();
                }
                case "/app/install":
                    return RootHelper.installApk(post(method, body, "path").requireNonEmptyString("path"), rootBudgetMs);
                case "/app/uninstall":
                    return RootHelper.uninstallPackage(post(method, body, "package").requireNonEmptyString("package"));
                case "/app/launch":
                    return RootHelper.launchComponent(post(method, body, "component").requireNonEmptyString("component"));
                case "/hide/status":
                    requireReadOnly(method, body);
                    return HideManager.status();
                case "/hide/apply":
                    post(method, body, "policy").requireObject("policy");
                    return HideManager.apply(body);
                case "/ota/check":
                    requireReadOnly(method, body);
                    return OtaManager.check();
                case "/ota/apply":
                    return OtaManager.apply(post(method, body, "channel").requireNonEmptyString("channel"));
                default:
                    return map("ok", false, "error", "not_found");
            }
        } catch (JsonRequest.InvalidRequest invalid) {
            throw invalid;
        } catch(Exception ignored) {
            return map("ok", false, "error", "internal_error");
        }
    }

    private static JsonRequest post(String method, String body, String... keys) {
        JsonRequest.requireMethod(method, "POST");
        return new JsonRequest(body).requireKeys(keys);
    }

    private static void requireReadOnly(String method, String body) {
        JsonRequest.requireMethod(method, "GET");
        JsonRequest.requireEmptyBody(body);
    }

    private Map<String, Object> routeGoogleIdentity(
            String method, String path, String body) {
        GoogleIdentityManager manager = googleIdentityManager;
        if (manager == null) {
            return map("ok", false, "schema", GoogleIdentityManager.SCHEMA,
                    "error", "google_identity_unavailable");
        }
        try {
            if ("/google-identity/inspect".equals(path)) {
                requireProxyMethod(method, "GET");
                ProxyManager.requireEmptyBody(body);
                return manager.inspect();
            }
            if ("/google-identity/status".equals(path)) {
                requireProxyMethod(method, "GET");
                ProxyManager.requireEmptyBody(body);
                return manager.status();
            }
            if ("/google-identity/activate".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 256);
                if (!request.keySet().equals(Collections.singleton("gsfAndroidId"))
                        || !(request.get("gsfAndroidId") instanceof String)) {
                    return map("ok", false, "schema", GoogleIdentityManager.SCHEMA,
                            "error", "invalid_request");
                }
                return manager.activate((String) request.get("gsfAndroidId"));
            }
            if ("/google-identity/online-checkin".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 256);
                Object previous = request.get("previousGsfSha256");
                Object timeout = request.get("timeoutMs");
                boolean validKeys = request.size() == 1 && request.containsKey("previousGsfSha256")
                        || request.size() == 2 && request.containsKey("previousGsfSha256")
                        && request.containsKey("timeoutMs");
                if (!validKeys || !(previous instanceof String)
                        || (!((String) previous).isEmpty() && !((String) previous).matches("[0-9a-f]{64}"))
                        || (timeout != null && (!(timeout instanceof Long)
                        || ((Long) timeout).longValue() < 1000L
                        || ((Long) timeout).longValue() > 120000L))) {
                    return map("ok", false, "schema", GoogleIdentityManager.SCHEMA,
                            "error", "invalid_request");
                }
                return manager.activateOnlineCheckin(
                        (String) previous, timeout == null ? 60000L : ((Long) timeout).longValue());
            }
            return map("ok", false, "schema", GoogleIdentityManager.SCHEMA,
                    "error", "not_found");
        } catch (Throwable ignored) {
            return map("ok", false, "schema", GoogleIdentityManager.SCHEMA,
                    "error", "google_identity_unavailable");
        }
    }

    private Map<String, Object> routeKeybox(String method, String path, String body, int rootBudgetMs) {
        boolean sourceHandled = false;
        try {
            if ("/keybox/status".equals(path)) {
                if ("POST".equals(method)) {
                    JsonRequest.requireEmptyBody(body);
                    if (!rootComponentReady()) return keyboxError("rootd_unavailable");
                    KeyboxManager manager = keyboxManager;
                    return manager == null
                            ? keyboxError("native_unavailable") : manager.checkStatus(rootBudgetMs);
                }
                requireKeyboxMethod(method, "GET");
                requireEmptyKeyboxBody(body);
                KeyboxManager manager = keyboxManager;
                return manager == null
                        ? keyboxError("native_unavailable") : manager.status();
            }
            if (!rootComponentReady()) return keyboxError("rootd_unavailable");
            if ("/keybox/source".equals(path)) {
                requireKeyboxMethod(method, "POST");
                JSONObject object = cameraObject(body, "stagingPath", "size", "sha256");
                String stagingPath = cameraString(object, "stagingPath", 128);
                long size = cameraLong(object, "size");
                String sha256 = cameraString(object, "sha256", 64);
                KeyboxManager manager = keyboxManager;
                if (manager == null) return keyboxError("native_unavailable");
                sourceHandled = true;
                return manager.importStaged(stagingPath, size, sha256);
            }
            if ("/keybox/clear".equals(path)) {
                requireKeyboxMethod(method, "POST");
                cameraObject(body);
                KeyboxManager manager = keyboxManager;
                if (!rootComponentReady()) return keyboxError("rootd_unavailable");
                return manager == null
                        ? keyboxError("native_unavailable") : manager.clear();
            }
            return keyboxError("invalid_request");
        } catch (JsonRequest.InvalidRequest invalid) {
            throw invalid;
        } catch (CameraRequestFailure ignored) {
            return keyboxError("invalid_request");
        } catch (KeyboxMethodFailure failure) {
            return keyboxError(failure.code);
        } catch (Throwable ignored) {
            return keyboxError("native_unavailable");
        } finally {
            if ("/keybox/source".equals(path) && !sourceHandled) {
                cleanupKeyboxStageFromBody(body);
            }
        }
    }

    private Map<String, Object> keyboxError(String error) {
        KeyboxManager manager = keyboxManager;
        Map<String, Object> response = manager == null
                ? map("ok", false, "configured", false, "ready", false, "active", false,
                        "algorithms", map("rsa", false, "ecdsa", false,
                                "rsaChainCount", 0, "ecdsaChainCount", 0))
                : manager.status();
        response.put("ok", false);
        response.put("error", error);
        return response;
    }

    private static void requireKeyboxMethod(String actual, String expected)
            throws KeyboxMethodFailure {
        if (!expected.equals(actual)) throw new KeyboxMethodFailure("method_not_allowed");
    }

    private static void requireEmptyKeyboxBody(String body) throws CameraRequestFailure {
        if (body != null && !body.trim().isEmpty()) {
            throw new CameraRequestFailure("invalid_request");
        }
    }
    private void cleanupKeyboxStageFromBody(String body) {
        KeyboxManager manager = keyboxManager;
        if (manager == null || body == null || body.length() == 0
                || body.length() > KeyboxManager.MAX_REQUEST_BODY_BYTES) return;
        try {
            JSONTokener tokener = new JSONTokener(body);
            Object parsed = tokener.nextValue();
            if (!(parsed instanceof JSONObject) || tokener.nextClean() != 0) return;
            Object value = ((JSONObject) parsed).opt("stagingPath");
            if (value instanceof String) manager.cleanupStaged((String) value);
        } catch (Throwable ignored) { }
    }


    private Map<String, Object> routeLocation(String method, String path, String body) throws Exception {
        LocationIdentityManager manager = locationIdentityManager;
        if (manager == null) return map("ok", false, "error", "location_unavailable");
        if ("/location/status".equals(path)) {
            requireProxyMethod(method, "GET");
            ProxyManager.requireEmptyBody(body);
            return manager.status();
        }
        if (!rootComponentReady()) {
            return map("ok", false, "error", "rootd_unavailable");
        }
        if ("/location/stage".equals(path)) {
            requireProxyMethod(method, "POST");
            return manager.stage(JsonRequest.parseObject(body, true));
        }
        if ("/location/coords".equals(path)) {
            requireProxyMethod(method, "POST");
            return manager.setCoords(JsonRequest.parseObject(body, true));
        }
        if ("/location/verify".equals(path)) {
            requireProxyMethod(method, "POST");
            return manager.verify(ProxyManager.parseObject(body, 4096));
        }
        return map("ok", false, "error", "not_found");
    }

    private Map<String, Object> routeProxy(String method, String path, String body) {
        try {
            if ("/proxy/status".equals(path)) {
                requireProxyMethod(method, "GET");
                ProxyManager.requireEmptyBody(body);
                return requireProxyManager().status();
            }
            if ("/proxy/source".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request =
                        ProxyManager.parseObject(body, ProxyManager.MAX_REQUEST_BODY_BYTES);
                try {
                    return requireProxyManager().setSource(request);
                } finally {
                    request.clear();
                }
            }
            if ("/proxy/enabled".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 4096);
                return requireProxyManager().setEnabled(request);
            }
            if ("/proxy/select".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 4096);
                return requireProxyManager().select(request);
            }
            if ("/proxy/clear".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 4096);
                return requireProxyManager().clear(request);
            }
            if ("/proxy/check".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 4096);
                return requireProxyManager().check(request);
            }
            if ("/proxy/export".equals(path)) {
                requireProxyMethod(method, "GET");
                ProxyManager.requireEmptyBody(body);
                return requireProxyManager().exportDesired();
            }
            if ("/proxy/agent-bootstrap".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request = ProxyManager.parseObject(body, 4096);
                ProxyAgentChannel channel = proxyAgentChannel;
                if (channel == null || proxyManager == null) {
                    throw new ProxyManager.ProxyException("proxy_unavailable");
                }
                return channel.bootstrap(request);
            }
            if ("/proxy/agent".equals(path)) {
                requireProxyMethod(method, "POST");
                Map<String, Object> request =
                        ProxyManager.parseObject(body, MAX_AGENT_BODY_BYTES);
                ProxyAgentChannel channel = proxyAgentChannel;
                if (channel == null || proxyManager == null) {
                    throw new ProxyManager.ProxyException("proxy_unavailable");
                }
                return channel.handle(request);
            }
            return map("ok", false, "error", "not_found");
        } catch (ProxyManager.ProxyException failure) {
            return map("ok", false, "error", failure.code);
        } catch (ProxyAgentChannel.AgentRejected ignored) {
            return map("ok", false, "error", "agent_rejected");
        } catch (Throwable ignored) {
            return map("ok", false, "error", "proxy_request_failed");
        }
    }

    private ProxyManager requireProxyManager() throws ProxyManager.ProxyException {
        ProxyManager manager = proxyManager;
        if (manager == null) {
            throw new ProxyManager.ProxyException("proxy_unavailable");
        }
        return manager;
    }

    private static void requireProxyMethod(String actual, String expected)
            throws ProxyManager.ProxyException {
        if (!expected.equals(actual)) {
            throw new ProxyManager.ProxyException("method_not_allowed");
        }
    }

    private boolean rootComponentReady() {
        BootstrapCoordinator coordinator = bootstrapCoordinator;
        return coordinator != null && coordinator.componentReady("root");
    }

    private boolean rootHealthReady() {
        RootHelper.ConnectionHandle handle = RootHelper.newConnectionHandle();
        try {
            Map<String, Object> status = RootHelper.status(10000, handle);
            return Boolean.TRUE.equals(status.get("ok"))
                    && Boolean.TRUE.equals(status.get("root"));
        } catch (Throwable ignored) {
            return false;
        } finally {
            handle.close();
        }
    }
    private Map<String,Object> routeCamera(String method, String path, String body) {
        try {
            CameraMediaManager manager = cameraMediaManager;
            if (manager != null && !"/camera/status".equals(path)
                    && !rootComponentReady()) {
                Map<String, Object> response = manager.status();
                response.put("ok", false);
                response.put("error", "rootd_unavailable");
                return response;
            }
            if (manager == null) {
                if ("/camera/status".equals(path)) {
                    requireCameraMethod(method, "GET");
                    requireEmptyCameraBody(body);
                    return CameraMediaManager.notReadyStatus();
                }
                if ("/camera/source".equals(path)) {
                    requireCameraMethod(method, "POST");
                    JSONObject object = cameraObject(
                            body, "kind", "stagingPath", "size", "sha256");
                    cameraString(object, "kind", 5);
                    cameraLong(object, "size");
                    cameraString(object, "sha256", 64);
                    RootHelper.cleanupCameraStage(
                            cameraString(object, "stagingPath", 128));
                    return CameraMediaManager.notReadyStatus();
                }
                if ("/camera/settings".equals(path)) {
                    requireCameraMethod(method, "POST");
                    JSONObject object = cameraObject(body, "mode");
                    cameraString(object, "mode", 11);
                    return CameraMediaManager.notReadyStatus();
                }
                if ("/camera/clear".equals(path)) {
                    requireCameraMethod(method, "POST");
                    JSONObject object = cameraObject(body, "kind");
                    cameraString(object, "kind", 5);
                    return CameraMediaManager.notReadyStatus();
                }
                if ("/camera/apply".equals(path)) {
                    requireCameraMethod(method, "POST");
                    cameraObject(body);
                    return CameraMediaManager.notReadyStatus();
                }
            }
            if ("/camera/status".equals(path)) {
                requireCameraMethod(method, "GET");
                requireEmptyCameraBody(body);
                return manager.status();
            }
            if ("/camera/source".equals(path)) {
                requireCameraMethod(method, "POST");
                JSONObject object = cameraObject(body, "kind", "stagingPath", "size", "sha256");
                String kind = cameraString(object, "kind", 5);
                String stagingPath = cameraString(object, "stagingPath", 128);
                long size = cameraLong(object, "size");
                String sha256 = cameraString(object, "sha256", 64);
                return manager.importStaged(kind, stagingPath, size, sha256);
            }
            if ("/camera/settings".equals(path)) {
                requireCameraMethod(method, "POST");
                JSONObject object = cameraObject(body, "mode");
                return manager.setMode(cameraString(object, "mode", 11));
            }
            if ("/camera/clear".equals(path)) {
                requireCameraMethod(method, "POST");
                JSONObject object = cameraObject(body, "kind");
                return manager.clear(cameraString(object, "kind", 5));
            }
            if ("/camera/apply".equals(path)) {
                requireCameraMethod(method, "POST");
                cameraObject(body);
                return manager.apply();
            }
            if ("/camera/self-test/start".equals(path)) {
                requireCameraMethod(method, "POST");
                JSONObject object = cameraObject(body, "runId");
                return CameraSelfTest.authorize(
                        this, cameraString(object, "runId", 32));
            }
            if ("/camera/self-test/status".equals(path)) {
                requireCameraMethod(method, "GET");
                requireEmptyCameraBody(body);
                return CameraSelfTest.status(this);
            }
            return map("ok", false, "error", "not found");
        } catch (CameraRequestFailure e) {
            return map("ok", false, "error", e.safeMessage);
        } catch (Throwable ignored) {
            return map("ok", false, "error", "camera request failed");
        }
    }

    private static void requireCameraMethod(String actual, String expected)
            throws CameraRequestFailure {
        if (!expected.equals(actual)) throw new CameraRequestFailure("method not allowed");
    }

    private static void requireEmptyCameraBody(String body) throws CameraRequestFailure {
        if (body != null && !body.trim().isEmpty()) {
            throw new CameraRequestFailure("invalid request body");
        }
    }

    private static JSONObject cameraObject(String body, String... fields)
            throws CameraRequestFailure {
        if (body == null || body.length() == 0 || body.length() > 2048) {
            throw new CameraRequestFailure("invalid request body");
        }
        if (!new StrictCameraObjectParser(body).parse()) {
            throw new CameraRequestFailure("invalid request body");
        }
        try {
            JSONTokener tokener = new JSONTokener(body);
            Object parsed = tokener.nextValue();
            if (!(parsed instanceof JSONObject) || tokener.nextClean() != 0) {
                throw new CameraRequestFailure("invalid request body");
            }
            JSONObject object = (JSONObject) parsed;
            Set<String> expected = new HashSet<>(Arrays.asList(fields));
            if (object.length() != expected.size()) {
                throw new CameraRequestFailure("invalid request schema");
            }
            Iterator<String> keys = object.keys();
            while (keys.hasNext()) {
                if (!expected.contains(keys.next())) {
                    throw new CameraRequestFailure("invalid request schema");
                }
            }
            return object;
        } catch (CameraRequestFailure e) {
            throw e;
        } catch (Throwable ignored) {
            throw new CameraRequestFailure("invalid request body");
        }
    }

    private static String cameraString(JSONObject object, String key, int maximum)
            throws CameraRequestFailure {
        try {
            Object value = object.get(key);
            if (!(value instanceof String)) throw new CameraRequestFailure("invalid request schema");
            String string = (String) value;
            if (string.length() == 0 || string.length() > maximum) {
                throw new CameraRequestFailure("invalid request schema");
            }
            return string;
        } catch (CameraRequestFailure e) {
            throw e;
        } catch (Throwable ignored) {
            throw new CameraRequestFailure("invalid request schema");
        }
    }

    private static long cameraLong(JSONObject object, String key) throws CameraRequestFailure {
        try {
            Object value = object.get(key);
            if (!(value instanceof Byte) && !(value instanceof Short)
                    && !(value instanceof Integer) && !(value instanceof Long)) {
                throw new CameraRequestFailure("invalid request schema");
            }
            return ((Number) value).longValue();
        } catch (CameraRequestFailure e) {
            throw e;
        } catch (Throwable ignored) {
            throw new CameraRequestFailure("invalid request schema");
        }
    }

    static boolean isStrictSimpleObject(String body) {
        return body != null && body.length() <= 1024
                && new StrictCameraObjectParser(body).parse();
    }

    private static final class StrictCameraObjectParser {
        private final String text;
        private final Set<String> keys = new HashSet<>();
        private int index;

        StrictCameraObjectParser(String text) {
            this.text = text;
        }

        boolean parse() {
            skipWhitespace();
            if (!take('{')) return false;
            skipWhitespace();
            if (take('}')) {
                skipWhitespace();
                return index == text.length();
            }
            while (true) {
                String key = parseString(true);
                if (key == null || !keys.add(key)) return false;
                skipWhitespace();
                if (!take(':')) return false;
                skipWhitespace();
                if (peek('\"')) {
                    if (parseString(false) == null) return false;
                } else if (!parseInteger()) {
                    return false;
                }
                skipWhitespace();
                if (take('}')) {
                    skipWhitespace();
                    return index == text.length();
                }
                if (!take(',')) return false;
                skipWhitespace();
            }
        }

        private String parseString(boolean key) {
            if (!take('\"')) return null;
            StringBuilder value = key ? new StringBuilder() : null;
            while (index < text.length()) {
                char c = text.charAt(index++);
                if (c == '\"') return key ? value.toString() : "";
                if (c < 0x20) return null;
                if (c == '\\') {
                    if (key || index >= text.length()) return null;
                    char escaped = text.charAt(index++);
                    if (escaped == 'u') {
                        for (int i = 0; i < 4; i++) {
                            if (index >= text.length() || Character.digit(text.charAt(index++), 16) < 0) {
                                return null;
                            }
                        }
                    } else if ("\"\\/bfnrt".indexOf(escaped) < 0) {
                        return null;
                    }
                } else if (key) {
                    value.append(c);
                }
            }
            return null;
        }

        private boolean parseInteger() {
            int start = index;
            if (peek('-')) index++;
            if (index >= text.length()) {
                index = start;
                return false;
            }
            if (text.charAt(index) == '0') {
                index++;
                if (index < text.length() && Character.isDigit(text.charAt(index))) {
                    index = start;
                    return false;
                }
                return true;
            }
            if (text.charAt(index) < '1' || text.charAt(index) > '9') {
                index = start;
                return false;
            }
            while (index < text.length() && Character.isDigit(text.charAt(index))) index++;
            return true;
        }

        private boolean peek(char wanted) {
            return index < text.length() && text.charAt(index) == wanted;
        }

        private boolean take(char wanted) {
            if (!peek(wanted)) return false;
            index++;
            return true;
        }

        private void skipWhitespace() {
            while (index < text.length()) {
                char c = text.charAt(index);
                if (c != ' ' && c != '\t' && c != '\r' && c != '\n') return;
                index++;
            }
        }
    }

    private static final class CameraRequestFailure extends Exception {
        final String safeMessage;
        CameraRequestFailure(String safeMessage) {
            this.safeMessage = safeMessage;
        }
    }

    private static final class KeyboxMethodFailure extends Exception {
        final String code;
        KeyboxMethodFailure(String code) { this.code = code; }
    }

    static Map<String,Object> map(Object... kv) { Map<String,Object> m = new LinkedHashMap<>(); for(int i=0;i+1<kv.length;i+=2)m.put(String.valueOf(kv[i]),kv[i+1]); return m; }
}
