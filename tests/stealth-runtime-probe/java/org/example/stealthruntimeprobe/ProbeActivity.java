package org.example.stealthruntimeprobe;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureFailure;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.CaptureResult;
import android.hardware.camera2.TotalCaptureResult;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.hardware.fingerprint.FingerprintManager;
import android.location.GnssStatus;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.Image;
import android.media.ImageReader;
import android.media.MediaRecorder;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.SystemClock;
import android.provider.Settings;
import android.util.Log;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class ProbeActivity extends Activity {
    private static final String TAG = "XenoidStealthProbe";
    private static final String SCHEMA = "dev.xenoid.stealth-runtime-probe/v1";
    private static final long MIN_SAMPLE_GAP_MS = 1750L;
    private static final long BASELINE_IMU_MS = 550L;
    private static final long POST_TAP_CAPTURE_MS = 450L;
    private static final long TAP_WAIT_TIMEOUT_MS = 8000L;
    private static final float GRAVITY_Z = 9.80665f;

    private static final String[] REQUIRED_FEATURES = new String[] {
            "android.hardware.camera",
            "android.hardware.camera.any",
            "android.hardware.camera.autofocus",
            "android.hardware.camera.flash",
            "android.hardware.camera.front",
            "android.hardware.camera.level.full",
            "android.hardware.fingerprint",
            "android.hardware.audio.output",
            "android.hardware.audio.low_latency",
            "android.hardware.microphone",
            "android.hardware.location",
            "android.hardware.location.gps",
            "android.hardware.location.network",
            "android.hardware.bluetooth",
            "android.hardware.bluetooth_le",
            "android.hardware.sensor.accelerometer",
            "android.hardware.sensor.barometer",
            "android.hardware.sensor.compass",
            "android.hardware.sensor.gyroscope",
            "android.hardware.sensor.light",
            "android.hardware.sensor.proximity",
            "android.hardware.sensor.stepcounter",
            "android.hardware.sensor.stepdetector",
    };

    private static final String[] FORBIDDEN_FEATURES = new String[] {
            "android.hardware.nfc",
            "android.hardware.uwb",
    };

    static {
        System.loadLibrary("stealth_runtime_probe");
    }

    static native String nativeStaticProbe(boolean includeGraphics);
    static native String nativeGraphicsProbe();
    static native String nativeTelemetrySample();

    private final AtomicBoolean started = new AtomicBoolean(false);
    private final AtomicBoolean touchRecorded = new AtomicBoolean(false);
    private final CountDownLatch touchLatch = new CountDownLatch(1);
    private volatile float touchX = -1f;
    private volatile float touchY = -1f;
    private volatile long touchEventNs = 0L;

    private final CountDownLatch isolatedLatch = new CountDownLatch(1);
    private final CountDownLatch isolatedGraphicsLatch = new CountDownLatch(1);
    private final AtomicReference<JSONObject> isolatedResult = new AtomicReference<>();
    private final AtomicReference<JSONObject> isolatedGraphicsResult = new AtomicReference<>();
    private final AtomicReference<Messenger> isolatedMessenger = new AtomicReference<>();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean boundIsolated = false;

    private final Handler isolatedReplyHandler = new Handler(Looper.getMainLooper(), message -> {
        if (message.what == IsolationProbeService.MSG_PROBE) {
            JSONObject out = new JSONObject();
            try {
                Bundle data = message.getData();
                boolean ok = data.getBoolean("ok", false);
                out.put("ok", ok);
                if (data.containsKey("payload")) {
                    JSONObject payload = new JSONObject(data.getString("payload"));
                    out.put("native", payload.getJSONObject("native"));
                    out.put("telemetry", payload.getJSONObject("telemetry"));
                    out.put("controlPackageVisible", payload.getBoolean("controlPackageVisible"));
                    out.put("controlLauncherVisible", payload.optBoolean("controlLauncherVisible", false));
                    out.put("packageCheckOutcome", payload.optString("packageCheckOutcome", ""));
                }
                if (data.containsKey("error")) {
                    out.put("error", data.getString("error"));
                }
            } catch (Exception error) {
                out = errorJson(error);
            }
            isolatedResult.compareAndSet(null, out);
            isolatedLatch.countDown();
            return true;
        }
        if (message.what == IsolationProbeService.MSG_GRAPHICS) {
            JSONObject gfx = new JSONObject();
            try {
                Bundle data = message.getData();
                gfx.put("ok", data.getBoolean("ok", false));
                if (data.containsKey("graphics")) {
                    JSONObject parsed = new JSONObject(data.getString("graphics"));
                    gfx.put("eglGles", parsed.getJSONObject("eglGles"));
                    gfx.put("vulkan", parsed.getJSONObject("vulkan"));
                }
                if (data.containsKey("error")) {
                    gfx.put("error", data.getString("error"));
                }
            } catch (Exception error) {
                gfx = errorJson(error);
            }
            isolatedGraphicsResult.compareAndSet(null, gfx);
            isolatedGraphicsLatch.countDown();
            return true;
        }
        return false;
    });

    private final ServiceConnection isolatedConnection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            try {
                Messenger target = new Messenger(service);
                isolatedMessenger.set(target);
                Message request = Message.obtain(null, IsolationProbeService.MSG_PROBE);
                request.replyTo = new Messenger(isolatedReplyHandler);
                target.send(request);
            } catch (Exception error) {
                isolatedResult.compareAndSet(null, errorJson(error));
                isolatedLatch.countDown();
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            isolatedGraphicsResult.compareAndSet(null, errorMessage("isolated_service_disconnected"));
            isolatedGraphicsLatch.countDown();
        }
    };

    private static final class ImuSample {
        final int type;
        final long elapsedNs;
        final float x;
        final float y;
        final float z;

        ImuSample(int type, long elapsedNs, float x, float y, float z) {
            this.type = type;
            this.elapsedNs = elapsedNs;
            this.x = x;
            this.y = y;
            this.z = z;
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setShowWhenLocked(true);
        setTurnScreenOn(true);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        View surface = new View(this);
        surface.setBackgroundColor(Color.BLACK);
        surface.setOnTouchListener((view, event) -> {
            if (event.getActionMasked() == MotionEvent.ACTION_DOWN) {
                if (touchRecorded.compareAndSet(false, true)) {
                    touchX = event.getRawX();
                    touchY = event.getRawY();
                    touchEventNs = SystemClock.elapsedRealtimeNanos();
                    touchLatch.countDown();
                }
            }
            return true;
        });
        setContentView(surface);

        if (started.compareAndSet(false, true)) {
            Thread worker = new Thread(this::runAllProbes, "stealth-probe-worker");
            worker.start();
        }
    }

    private void runAllProbes() {
        JSONObject root = new JSONObject();
        try {
            root.put("schema", SCHEMA);
            JSONObject isolated = probeIsolatedService();
            JSONObject ordinary = new JSONObject();
            ordinary.put("native", new JSONObject(nativeStaticProbe(true)));
            ordinary.put("packages", probePackages());
            ordinary.put("features", probeFeatures());
            ordinary.put("getprop", probeGetprop());
            ordinary.put("accessibility", probeAccessibility());
            ordinary.put("fingerprint", probeFingerprint());
            ordinary.put("audio", probeAudioMic());
            ordinary.put("gnss", probeGnss());
            ordinary.put("camera", probeCamera2());
            ordinary.put("telemetryAndImu", probeDynamicTelemetryAndTapImu());

            root.put("ordinary", ordinary);
            root.put("isolated", isolated);
            root.put("ok", true);
        } catch (Exception error) {
            try {
                root.put("schema", SCHEMA);
                root.put("ok", false);
                root.put("error", error.getClass().getSimpleName()
                        + (error.getMessage() != null ? ": " + error.getMessage() : ""));
            } catch (Exception ignored) {
            }
        }

        writeResultAtomically(root);
        Log.i(TAG, "COMPLETED ok=" + root.optBoolean("ok", false));
        if (boundIsolated) {
            mainHandler.post(() -> {
                try {
                    unbindService(isolatedConnection);
                } catch (Exception ignored) {
                }
            });
        }
        mainHandler.post(this::finish);
    }

    private JSONObject probeIsolatedService() {
        CountDownLatch bindStarted = new CountDownLatch(1);
        AtomicBoolean bindOk = new AtomicBoolean(false);
        mainHandler.post(() -> {
            try {
                Intent intent = new Intent(ProbeActivity.this, IsolationProbeService.class);
                boolean ok = bindService(intent, isolatedConnection, Context.BIND_AUTO_CREATE);
                bindOk.set(ok);
                boundIsolated = ok;
            } catch (Exception error) {
                isolatedResult.compareAndSet(null, errorJson(error));
                isolatedLatch.countDown();
            } finally {
                bindStarted.countDown();
            }
        });
        try {
            bindStarted.await(5, TimeUnit.SECONDS);
            if (!bindOk.get() && isolatedResult.get() == null) {
                return errorMessage("isolated_bind_failed");
            }
            if (!isolatedLatch.await(10, TimeUnit.SECONDS)) {
                return errorMessage("isolated_probe_timeout");
            }
            JSONObject res = isolatedResult.get();
            if (res == null) {
                return errorMessage("isolated_probe_empty");
            }
            Messenger target = isolatedMessenger.get();
            if (res.optBoolean("ok", false) && target != null) {
                try {
                    Message gfxReq = Message.obtain(null, IsolationProbeService.MSG_GRAPHICS);
                    gfxReq.replyTo = new Messenger(isolatedReplyHandler);
                    target.send(gfxReq);
                    if (isolatedGraphicsLatch.await(8, TimeUnit.SECONDS)) {
                        JSONObject gfx = isolatedGraphicsResult.get();
                        res.put("graphics", gfx != null ? gfx : errorMessage("isolated_graphics_empty"));
                    } else {
                        res.put("graphics", errorMessage("isolated_graphics_timeout"));
                    }
                } catch (Exception error) {
                    try {
                        res.put("graphics", errorJson(error));
                    } catch (Exception ignored) {
                    }
                }
            }
            return res;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return errorMessage("isolated_probe_interrupted");
        }
    }

    private JSONObject probePackages() throws Exception {
        PackageManager pm = getPackageManager();
        JSONObject out = new JSONObject();
        boolean nameNotFound = false;
        boolean packageVisible = false;
        try {
            pm.getPackageInfo("dev.xenoid.daemon", 0);
            packageVisible = true;
        } catch (PackageManager.NameNotFoundException expected) {
            nameNotFound = true;
        }
        boolean listed = false;
        for (PackageInfo info : pm.getInstalledPackages(0)) {
            if ("dev.xenoid.daemon".equals(info.packageName)) {
                listed = true;
                break;
            }
        }
        boolean launcherVisible = false;
        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for (ResolveInfo info : pm.queryIntentActivities(launcher, 0)) {
            if (info.activityInfo != null && "dev.xenoid.daemon".equals(info.activityInfo.packageName)) {
                launcherVisible = true;
                break;
            }
        }
        out.put("controlPackageNameNotFound", nameNotFound);
        out.put("controlPackageVisible", packageVisible);
        out.put("controlPackageListed", listed);
        out.put("controlLauncherVisible", launcherVisible);
        return out;
    }

    private JSONObject probeFeatures() throws Exception {
        PackageManager pm = getPackageManager();
        JSONArray missing = new JSONArray();
        JSONArray presentForbidden = new JSONArray();
        for (String feature : REQUIRED_FEATURES) {
            if (!pm.hasSystemFeature(feature)) missing.put(feature);
        }
        for (String feature : FORBIDDEN_FEATURES) {
            if (pm.hasSystemFeature(feature)) presentForbidden.put(feature);
        }
        JSONObject out = new JSONObject();
        out.put("requiredCount", REQUIRED_FEATURES.length);
        out.put("missing", missing);
        out.put("presentForbidden", presentForbidden);
        return out;
    }

    private JSONObject probeGetprop() throws Exception {
        JSONObject out = new JSONObject();
        Process process = new ProcessBuilder("/system/bin/getprop")
                .redirectErrorStream(true)
                .start();
        int lineCount = 0;
        JSONArray leaked = new JSONArray();
        String[] markers = new String[] {"xenoid", "redroid", "qemu", "swiftshader", "goldfish", "ranchu"};
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lineCount++;
                String lowered = line.toLowerCase(Locale.US);
                for (String marker : markers) {
                    if (lowered.contains(marker)) {
                        if (leaked.length() < 32) leaked.put(line);
                        break;
                    }
                }
            }
        }
        boolean finished = process.waitFor(5, TimeUnit.SECONDS);
        if (!finished) process.destroyForcibly();
        out.put("exitCode", finished ? process.exitValue() : -1);
        out.put("lineCount", lineCount);
        out.put("leakedCount", leaked.length());
        out.put("leaked", leaked);
        return out;
    }

    private JSONObject probeAccessibility() throws Exception {
        JSONObject out = new JSONObject();
        AccessibilityManager am = getSystemService(AccessibilityManager.class);
        boolean enabled = am != null && am.isEnabled();
        JSONArray services = new JSONArray();
        if (am != null) {
            List<AccessibilityServiceInfo> list = am.getEnabledAccessibilityServiceList(
                    AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            if (list != null) {
                for (AccessibilityServiceInfo info : list) {
                    services.put(info.getId());
                }
            }
        }
        String secureSetting = Settings.Secure.getString(
                getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        out.put("managerEnabled", enabled);
        out.put("enabledServiceCount", services.length());
        out.put("enabledServices", services);
        out.put("secureSetting", secureSetting == null ? "" : secureSetting);
        return out;
    }

    @SuppressWarnings("deprecation")
    private JSONObject probeFingerprint() throws Exception {
        JSONObject out = new JSONObject();
        PackageManager pm = getPackageManager();
        out.put("featurePresent", pm.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT));
        FingerprintManager fm = getSystemService(FingerprintManager.class);
        boolean hardwareDetected = false;
        boolean hasEnrolled = false;
        if (fm != null) {
            hardwareDetected = fm.isHardwareDetected();
            hasEnrolled = fm.hasEnrolledFingerprints();
        }
        BiometricManager bm = getSystemService(BiometricManager.class);
        int strongStatus = bm != null
                ? bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                : -999;
        out.put("managerPresent", fm != null);
        out.put("hardwareDetected", hardwareDetected);
        out.put("hasEnrolled", hasEnrolled);
        out.put("biometricStrongStatus", strongStatus);
        return out;
    }

    private JSONObject probeAudioMic() {
        JSONObject out = new JSONObject();
        AudioRecord record = null;
        try {
            int sampleRate = 48000;
            int minBytes = AudioRecord.getMinBufferSize(
                    sampleRate, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
            if (minBytes <= 0) {
                return errorMessage("audio_min_buffer_invalid:" + minBytes);
            }
            int bufferBytes = Math.max(minBytes * 2, sampleRate / 5 * 2);
            record = new AudioRecord.Builder()
                    .setAudioSource(MediaRecorder.AudioSource.MIC)
                    .setAudioFormat(new AudioFormat.Builder()
                            .setSampleRate(sampleRate)
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setChannelMask(AudioFormat.CHANNEL_IN_MONO)
                            .build())
                    .setBufferSizeInBytes(bufferBytes)
                    .build();
            int state = record.getState();
            out.put("state", state);
            if (state != AudioRecord.STATE_INITIALIZED) {
                out.put("ok", false);
                out.put("error", "audio_record_uninitialized");
                return out;
            }
            short[] chunk = new short[2400];
            int targetSamples = 9600;
            int totalSamples = 0;
            int nonZero = 0;
            int peakAbs = 0;
            double sumSq = 0.0;
            Set<Short> distinct = new HashSet<>();
            record.startRecording();
            long deadline = SystemClock.elapsedRealtime() + 3000L;
            while (totalSamples < targetSamples && SystemClock.elapsedRealtime() < deadline) {
                int read = record.read(chunk, 0, chunk.length, AudioRecord.READ_BLOCKING);
                if (read < 0) {
                    out.put("ok", false);
                    out.put("error", "audio_read_error:" + read);
                    return out;
                }
                for (int i = 0; i < read; ++i) {
                    short sample = chunk[i];
                    int abs = Math.abs(sample);
                    if (sample != 0) nonZero++;
                    if (abs > peakAbs) peakAbs = abs;
                    sumSq += (double) sample * (double) sample;
                    if (distinct.size() < 64) distinct.add(sample);
                }
                totalSamples += read;
            }
            double rms = totalSamples > 0 ? Math.sqrt(sumSq / totalSamples) : 0.0;
            out.put("ok", true);
            out.put("sampleRate", sampleRate);
            out.put("samplesRead", totalSamples);
            out.put("nonZeroSamples", nonZero);
            out.put("distinctValues", distinct.size());
            out.put("peakAbs", peakAbs);
            out.put("rms", rms);
            return out;
        } catch (Exception error) {
            return errorJson(error);
        } finally {
            if (record != null) {
                try {
                    record.stop();
                } catch (Exception ignored) {
                }
                try {
                    record.release();
                } catch (Exception ignored) {
                }
            }
        }
    }

    private JSONObject probeGnss() {
        JSONObject out = new JSONObject();
        LocationManager lm = getSystemService(LocationManager.class);
        if (lm == null) return errorMessage("location_manager_null");
        HandlerThread thread = new HandlerThread("stealth-gnss");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
        Executor executor = handler::post;

        final CountDownLatch doneLatch = new CountDownLatch(1);
        final AtomicReference<Location> bestLocation = new AtomicReference<>();
        final int[] bestSvTotal = new int[] {0};
        final int[] bestUsedInFix = new int[] {0};
        final Set<Integer> constellations = Collections.synchronizedSet(new HashSet<>());
        final double[] cn0Range = new double[] {Double.POSITIVE_INFINITY, 0.0};

        GnssStatus.Callback statusCallback = new GnssStatus.Callback() {
            @Override
            public void onSatelliteStatusChanged(GnssStatus status) {
                int count = status.getSatelliteCount();
                int used = 0;
                for (int i = 0; i < count; ++i) {
                    if (status.usedInFix(i)) used++;
                    constellations.add(status.getConstellationType(i));
                    float cn0 = status.getCn0DbHz(i);
                    if (cn0 > 0f) {
                        if (cn0 < cn0Range[0]) cn0Range[0] = cn0;
                        if (cn0 > cn0Range[1]) cn0Range[1] = cn0;
                    }
                }
                if (used > bestUsedInFix[0] || (used == bestUsedInFix[0] && count > bestSvTotal[0])) {
                    bestUsedInFix[0] = used;
                    bestSvTotal[0] = count;
                }
                if (bestUsedInFix[0] >= 10 && bestLocation.get() != null) {
                    doneLatch.countDown();
                }
            }
        };

        LocationListener locationListener = location -> {
            bestLocation.set(location);
            if (bestUsedInFix[0] >= 10) {
                doneLatch.countDown();
            }
        };

        try {
            boolean gpsEnabled = lm.isProviderEnabled(LocationManager.GPS_PROVIDER);
            out.put("gpsProviderEnabled", gpsEnabled);
            boolean registered = lm.registerGnssStatusCallback(executor, statusCallback);
            out.put("callbackRegistered", registered);
            lm.requestLocationUpdates(
                    LocationManager.GPS_PROVIDER, 500L, 0f, locationListener, thread.getLooper());
            doneLatch.await(10, TimeUnit.SECONDS);

            Location fix = bestLocation.get();
            out.put("ok", true);
            out.put("satelliteCount", bestSvTotal[0]);
            out.put("usedInFixCount", bestUsedInFix[0]);
            out.put("constellationCount", constellations.size());
            out.put("cn0Min", Double.isFinite(cn0Range[0]) ? cn0Range[0] : 0.0);
            out.put("cn0Max", cn0Range[1]);
            out.put("hasLocationFix", fix != null);
            if (fix != null) {
                out.put("latitude", fix.getLatitude());
                out.put("longitude", fix.getLongitude());
                out.put("accuracy", fix.getAccuracy());
            }
            return out;
        } catch (Exception error) {
            return errorJson(error);
        } finally {
            try {
                lm.unregisterGnssStatusCallback(statusCallback);
            } catch (Exception ignored) {
            }
            try {
                lm.removeUpdates(locationListener);
            } catch (Exception ignored) {
            }
            thread.quitSafely();
        }
    }

    private JSONObject probeCamera2() {
        JSONObject out = new JSONObject();
        CameraManager manager = getSystemService(CameraManager.class);
        if (manager == null) return errorMessage("camera_manager_null");

        HandlerThread thread = new HandlerThread("stealth-camera");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
        Executor executor = handler::post;
        CameraDevice device = null;
        CameraCaptureSession session = null;
        ImageReader reader = null;

        try {
            String cameraId = "0";
            CameraCharacteristics chars = manager.getCameraCharacteristics(cameraId);
            Integer hwLevel = chars.get(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL);
            Integer tsSource = chars.get(CameraCharacteristics.SENSOR_INFO_TIMESTAMP_SOURCE);
            Boolean aeLockAvail = chars.get(CameraCharacteristics.CONTROL_AE_LOCK_AVAILABLE);
            Boolean awbLockAvail = chars.get(CameraCharacteristics.CONTROL_AWB_LOCK_AVAILABLE);
            Float minFocusDist = chars.get(CameraCharacteristics.LENS_INFO_MINIMUM_FOCUS_DISTANCE);
            int[] afModes = chars.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);

            out.put("cameraId", cameraId);
            out.put("hardwareLevel", hwLevel != null ? hwLevel : -1);
            out.put("isFullLevel", Integer.valueOf(
                    CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_FULL).equals(hwLevel));
            out.put("timestampSource", tsSource != null ? tsSource : -1);
            out.put("aeLockAvailable", Boolean.TRUE.equals(aeLockAvail));
            out.put("awbLockAvailable", Boolean.TRUE.equals(awbLockAvail));
            out.put("minimumFocusDistance", minFocusDist != null ? minFocusDist : 0f);
            JSONArray afModesJson = new JSONArray();
            if (afModes != null) {
                for (int mode : afModes) afModesJson.put(mode);
            }
            out.put("afAvailableModes", afModesJson);

            CountDownLatch openLatch = new CountDownLatch(1);
            AtomicReference<CameraDevice> opened = new AtomicReference<>();
            AtomicReference<String> openError = new AtomicReference<>();
            manager.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice cam) {
                    opened.set(cam);
                    openLatch.countDown();
                }

                @Override
                public void onDisconnected(CameraDevice cam) {
                    cam.close();
                    openError.compareAndSet(null, "camera_disconnected");
                    openLatch.countDown();
                }

                @Override
                public void onError(CameraDevice cam, int error) {
                    cam.close();
                    openError.compareAndSet(null, "camera_open_error:" + error);
                    openLatch.countDown();
                }
            }, handler);
            if (!openLatch.await(10, TimeUnit.SECONDS) || opened.get() == null) {
                return errorMessage(openError.get() != null ? openError.get() : "camera_open_timeout");
            }
            device = opened.get();

            reader = ImageReader.newInstance(320, 240, ImageFormat.YUV_420_888, 3);
            AtomicInteger framesDelivered = new AtomicInteger(0);
            reader.setOnImageAvailableListener(r -> {
                Image image = r.acquireLatestImage();
                if (image != null) {
                    framesDelivered.incrementAndGet();
                    image.close();
                }
            }, handler);
            CountDownLatch sessionLatch = new CountDownLatch(1);
            AtomicReference<CameraCaptureSession> configured = new AtomicReference<>();
            AtomicReference<String> sessionError = new AtomicReference<>();
            SessionConfiguration config = new SessionConfiguration(
                    SessionConfiguration.SESSION_REGULAR,
                    Collections.singletonList(new OutputConfiguration(reader.getSurface())),
                    executor,
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession s) {
                            configured.set(s);
                            sessionLatch.countDown();
                        }

                        @Override
                        public void onConfigureFailed(CameraCaptureSession s) {
                            sessionError.compareAndSet(null, "camera_session_configure_failed");
                            sessionLatch.countDown();
                        }
                    });
            device.createCaptureSession(config);
            if (!sessionLatch.await(10, TimeUnit.SECONDS) || configured.get() == null) {
                return errorMessage(sessionError.get() != null ? sessionError.get() : "camera_session_timeout");
            }
            session = configured.get();

            CaptureRequest.Builder req = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            req.addTarget(reader.getSurface());
            req.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_AUTO);
            req.set(CaptureRequest.CONTROL_AE_LOCK, true);
            req.set(CaptureRequest.CONTROL_AWB_LOCK, true);

            JSONArray afStates = new JSONArray();
            boolean sawActiveScan = false;
            boolean sawFocusedLocked = false;
            boolean lockedLensStationary = false;
            boolean aeLocked = false;
            boolean awbLocked = false;
            int cancelAfState = -1;

            for (int frame = 0; frame < 6; ++frame) {
                int trigger = frame == 0
                        ? CaptureRequest.CONTROL_AF_TRIGGER_START
                        : frame == 5
                        ? CaptureRequest.CONTROL_AF_TRIGGER_CANCEL
                        : CaptureRequest.CONTROL_AF_TRIGGER_IDLE;
                req.set(CaptureRequest.CONTROL_AF_TRIGGER, trigger);
                TotalCaptureResult result = captureOne(session, req.build(), handler);
                // Images are drained asynchronously on the camera handler thread.

                Integer af = result.get(CaptureResult.CONTROL_AF_STATE);
                Integer ae = result.get(CaptureResult.CONTROL_AE_STATE);
                Integer awb = result.get(CaptureResult.CONTROL_AWB_STATE);
                Integer lens = result.get(CaptureResult.LENS_STATE);
                int afVal = af != null ? af : -1;
                afStates.put(afVal);
                if (afVal == CaptureResult.CONTROL_AF_STATE_ACTIVE_SCAN) sawActiveScan = true;
                if (afVal == CaptureResult.CONTROL_AF_STATE_FOCUSED_LOCKED) {
                    sawFocusedLocked = true;
                    lockedLensStationary = Integer.valueOf(CaptureResult.LENS_STATE_STATIONARY).equals(lens);
                }
                if (Integer.valueOf(CaptureResult.CONTROL_AE_STATE_LOCKED).equals(ae)) aeLocked = true;
                if (Integer.valueOf(CaptureResult.CONTROL_AWB_STATE_LOCKED).equals(awb)) awbLocked = true;
                if (frame == 5) cancelAfState = afVal;
            }

            out.put("ok", true);
            out.put("afStates", afStates);
            out.put("sawActiveScan", sawActiveScan);
            out.put("sawFocusedLocked", sawFocusedLocked);
            out.put("lockedLensStationary", lockedLensStationary);
            out.put("aeLocked", aeLocked);
            out.put("awbLocked", awbLocked);
            out.put("cancelAfState", cancelAfState);
            out.put("framesDelivered", framesDelivered.get());
            return out;
        } catch (Exception error) {
            return errorJson(error);
        } finally {
            if (session != null) {
                try {
                    session.close();
                } catch (Exception ignored) {
                }
            }
            if (device != null) {
                try {
                    device.close();
                } catch (Exception ignored) {
                }
            }
            if (reader != null) {
                try {
                    reader.close();
                } catch (Exception ignored) {
                }
            }
            thread.quitSafely();
        }
    }

    private static TotalCaptureResult captureOne(
            CameraCaptureSession session, CaptureRequest request, Handler handler) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<TotalCaptureResult> out = new AtomicReference<>();
        AtomicReference<String> error = new AtomicReference<>();
        session.capture(request, new CameraCaptureSession.CaptureCallback() {
            @Override
            public void onCaptureCompleted(
                    CameraCaptureSession s, CaptureRequest r, TotalCaptureResult result) {
                out.set(result);
                latch.countDown();
            }

            @Override
            public void onCaptureFailed(
                    CameraCaptureSession s, CaptureRequest r, CaptureFailure failure) {
                error.set("camera_capture_failed:" + failure.getReason());
                latch.countDown();
            }
        }, handler);
        if (!latch.await(5, TimeUnit.SECONDS)) {
            throw new IllegalStateException("camera_capture_timeout");
        }
        if (error.get() != null) {
            throw new IllegalStateException(error.get());
        }
        if (out.get() == null) {
            throw new IllegalStateException("camera_capture_null_result");
        }
        return out.get();
    }

    private JSONObject probeDynamicTelemetryAndTapImu() throws Exception {
        JSONObject out = new JSONObject();
        SensorManager sm = getSystemService(SensorManager.class);
        if (sm == null) return errorMessage("sensor_manager_null");

        Sensor accel = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        Sensor linear = sm.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION);
        Sensor gyro = sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE);

        HandlerThread sensorThread = new HandlerThread("stealth-imu");
        sensorThread.start();
        Handler sensorHandler = new Handler(sensorThread.getLooper());

        final List<ImuSample> samples = new ArrayList<>(2048);
        SensorEventListener listener = new SensorEventListener() {
            @Override
            public void onSensorChanged(SensorEvent event) {
                if (event == null || event.values == null || event.values.length < 3) return;
                int type = event.sensor.getType();
                long ts = event.timestamp > 0L ? event.timestamp : SystemClock.elapsedRealtimeNanos();
                synchronized (samples) {
                    if (samples.size() < 8192) {
                        samples.add(new ImuSample(type, ts, event.values[0], event.values[1], event.values[2]));
                    }
                }
            }

            @Override
            public void onAccuracyChanged(Sensor sensor, int accuracy) {
            }
        };

        try {
            if (accel != null) sm.registerListener(listener, accel, SensorManager.SENSOR_DELAY_FASTEST, sensorHandler);
            if (linear != null) sm.registerListener(listener, linear, SensorManager.SENSOR_DELAY_FASTEST, sensorHandler);
            if (gyro != null) sm.registerListener(listener, gyro, SensorManager.SENSOR_DELAY_FASTEST, sensorHandler);

            long sample1ElapsedNs = SystemClock.elapsedRealtimeNanos();
            JSONObject sample1 = new JSONObject(nativeTelemetrySample());

            SystemClock.sleep(BASELINE_IMU_MS);
            long baselineEndNs = SystemClock.elapsedRealtimeNanos();

            File dir = getExternalFilesDir(null);
            File tapDispatchedFile = dir != null ? new File(dir, "tap-dispatched.txt") : null;
            if (tapDispatchedFile != null && tapDispatchedFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tapDispatchedFile.delete();
            }

            writeTextAtomically("ready-for-tap.txt", "ready=1\nboottimeNs=" + sample1ElapsedNs + "\n");
            Log.i(TAG, "READY_FOR_TAP");

            long waitDeadlineMs = SystemClock.elapsedRealtime() + TAP_WAIT_TIMEOUT_MS;
            long tapFileDetectedNs = 0L;
            while (SystemClock.elapsedRealtime() < waitDeadlineMs) {
                if (touchRecorded.get()) break;
                if (tapDispatchedFile != null && tapDispatchedFile.exists()) {
                    tapFileDetectedNs = SystemClock.elapsedRealtimeNanos();
                    // Give MotionEvent a brief window to arrive on the main looper too.
                    touchLatch.await(150, TimeUnit.MILLISECONDS);
                    break;
                }
                touchLatch.await(50, TimeUnit.MILLISECONDS);
            }

            long tapAnchorNs = touchRecorded.get()
                    ? touchEventNs
                    : (tapFileDetectedNs > 0L ? tapFileDetectedNs - 100_000_000L : SystemClock.elapsedRealtimeNanos());

            long postTapDeadlineMs = SystemClock.elapsedRealtime() + POST_TAP_CAPTURE_MS;
            long minSample2Ms = (sample1ElapsedNs / 1_000_000L) + MIN_SAMPLE_GAP_MS;
            long targetWakeMs = Math.max(postTapDeadlineMs, minSample2Ms);
            long remainingMs = targetWakeMs - SystemClock.elapsedRealtime();
            if (remainingMs > 0) {
                SystemClock.sleep(remainingMs);
            }

            long sample2ElapsedNs = SystemClock.elapsedRealtimeNanos();
            JSONObject sample2 = new JSONObject(nativeTelemetrySample());
            long s1Free = sample1.getJSONObject("rawSysinfo").optLong("freeramBytes", 0L);
            long s2Free = sample2.getJSONObject("rawSysinfo").optLong("freeramBytes", 0L);
            if (s1Free > 0L && s2Free == s1Free) {
                // Eliminate symmetric phase-reflection collision on the 250ms triangle wave
                // without weakening failure on static/frozen freeram.
                SystemClock.sleep(350L);
                sample2ElapsedNs = SystemClock.elapsedRealtimeNanos();
                sample2 = new JSONObject(nativeTelemetrySample());
            }

            List<ImuSample> snapshot;
            synchronized (samples) {
                snapshot = new ArrayList<>(samples);
            }

            double baseAccelZPeak = 0.0;
            double baseAccelZSumSq = 0.0;
            double baseLinearPeak = 0.0;
            double baseGyroPeak = 0.0;
            double baseGyroSumSq = 0.0;
            double baseGyroXSumSq = 0.0;
            int baseAccelCount = 0;
            int baseLinearCount = 0;
            int baseGyroCount = 0;

            double tapAccelZPeak = 0.0;
            double tapLinearPeak = 0.0;
            double tapGyroPeak = 0.0;
            double tapGyroXPeak = 0.0;
            int tapAccelCount = 0;
            int tapLinearCount = 0;
            int tapGyroCount = 0;
            long peakAccelNs = 0L;
            long peakLinearNs = 0L;
            long peakGyroNs = 0L;

            long tapWinStartNs = tapAnchorNs - 100_000_000L;
            long tapWinEndNs = tapAnchorNs + 450_000_000L;

            for (ImuSample s : snapshot) {
                boolean inBaseline = s.elapsedNs >= sample1ElapsedNs && s.elapsedNs <= baselineEndNs;
                boolean inTap = s.elapsedNs >= tapWinStartNs && s.elapsedNs <= tapWinEndNs;
                if (s.type == Sensor.TYPE_ACCELEROMETER) {
                    double devZ = Math.abs(s.z - GRAVITY_Z);
                    if (inBaseline) {
                        baseAccelCount++;
                        baseAccelZSumSq += devZ * devZ;
                        if (devZ > baseAccelZPeak) baseAccelZPeak = devZ;
                    }
                    if (inTap) {
                        tapAccelCount++;
                        if (devZ > tapAccelZPeak) {
                            tapAccelZPeak = devZ;
                            peakAccelNs = s.elapsedNs;
                        }
                    }
                } else if (s.type == Sensor.TYPE_LINEAR_ACCELERATION) {
                    double mag = Math.sqrt((double) s.x * s.x + (double) s.y * s.y + (double) s.z * s.z);
                    if (inBaseline) {
                        baseLinearCount++;
                        if (mag > baseLinearPeak) baseLinearPeak = mag;
                    }
                    if (inTap) {
                        tapLinearCount++;
                        if (mag > tapLinearPeak) {
                            tapLinearPeak = mag;
                            peakLinearNs = s.elapsedNs;
                        }
                    }
                } else if (s.type == Sensor.TYPE_GYROSCOPE) {
                    double magSq = (double) s.x * s.x + (double) s.y * s.y + (double) s.z * s.z;
                    double mag = Math.sqrt(magSq);
                    double absX = Math.abs(s.x);
                    if (inBaseline) {
                        baseGyroCount++;
                        baseGyroSumSq += magSq;
                        baseGyroXSumSq += absX * absX;
                        if (mag > baseGyroPeak) baseGyroPeak = mag;
                    }
                    if (inTap) {
                        tapGyroCount++;
                        if (absX > tapGyroXPeak) tapGyroXPeak = absX;
                        if (mag > tapGyroPeak) {
                            tapGyroPeak = mag;
                            peakGyroNs = s.elapsedNs;
                        }
                    }
                }
            }

            double baseAccelZRms = baseAccelCount > 0 ? Math.sqrt(baseAccelZSumSq / baseAccelCount) : 0.0;
            double baseGyroRms = baseGyroCount > 0 ? Math.sqrt(baseGyroSumSq / baseGyroCount) : 0.0;
            double baseGyroXRms = baseGyroCount > 0 ? Math.sqrt(baseGyroXSumSq / baseGyroCount) : 0.0;

            JSONObject imu = new JSONObject();
            imu.put("accelSensorPresent", accel != null);
            imu.put("linearSensorPresent", linear != null);
            imu.put("gyroSensorPresent", gyro != null);
            imu.put("touchEventReceived", touchRecorded.get());
            imu.put("touchX", touchX);
            imu.put("touchY", touchY);
            imu.put("touchEventNs", touchEventNs);
            imu.put("tapAnchorNs", tapAnchorNs);
            imu.put("tapDispatchedFileSeen", tapFileDetectedNs > 0L);
            imu.put("totalSamples", snapshot.size());
            imu.put("baselineAccelSamples", baseAccelCount);
            imu.put("baselineLinearSamples", baseLinearCount);
            imu.put("baselineGyroSamples", baseGyroCount);
            imu.put("baselineAccelZPeak", baseAccelZPeak);
            imu.put("baselineAccelZRms", baseAccelZRms);
            imu.put("baselineLinearPeak", baseLinearPeak);
            imu.put("baselineGyroPeak", baseGyroPeak);
            imu.put("baselineGyroRms", baseGyroRms);
            imu.put("baselineGyroXRms", baseGyroXRms);
            imu.put("tapAccelSamples", tapAccelCount);
            imu.put("tapLinearSamples", tapLinearCount);
            imu.put("tapGyroSamples", tapGyroCount);
            imu.put("tapAccelZPeak", tapAccelZPeak);
            imu.put("tapLinearPeak", tapLinearPeak);
            imu.put("tapGyroPeak", tapGyroPeak);
            imu.put("tapGyroXPeak", tapGyroXPeak);
            imu.put("peakAccelDeltaMs", peakAccelNs > 0L ? (peakAccelNs - tapAnchorNs) / 1_000_000.0 : -9999.0);
            imu.put("peakLinearDeltaMs", peakLinearNs > 0L ? (peakLinearNs - tapAnchorNs) / 1_000_000.0 : -9999.0);
            imu.put("peakGyroDeltaMs", peakGyroNs > 0L ? (peakGyroNs - tapAnchorNs) / 1_000_000.0 : -9999.0);

            out.put("sampleGapMs", (sample2ElapsedNs - sample1ElapsedNs) / 1_000_000.0);
            out.put("sample1", sample1);
            out.put("sample2", sample2);
            out.put("imu", imu);
            return out;
        } finally {
            sm.unregisterListener(listener);
            sensorThread.quitSafely();
        }
    }

    private void writeTextAtomically(String fileName, String content) {
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) return;
            File tmp = new File(dir, fileName + ".tmp");
            File dst = new File(dir, fileName);
            try (FileOutputStream stream = new FileOutputStream(tmp)) {
                stream.write(content.getBytes(StandardCharsets.UTF_8));
                stream.getFD().sync();
            }
            if (!tmp.renameTo(dst)) {
                try (FileOutputStream stream = new FileOutputStream(dst)) {
                    stream.write(content.getBytes(StandardCharsets.UTF_8));
                    stream.getFD().sync();
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        } catch (Exception writeFailure) {
            Log.w(TAG, "write failed for " + fileName, writeFailure);
        }
    }

    private void writeResultAtomically(JSONObject result) {
        writeTextAtomically("probe-result.json", result.toString());
    }

    private static JSONObject errorMessage(String code) {
        JSONObject obj = new JSONObject();
        try {
            obj.put("ok", false);
            obj.put("error", code);
        } catch (Exception ignored) {
        }
        return obj;
    }

    private static JSONObject errorJson(Exception error) {
        return errorMessage(error.getClass().getSimpleName()
                + (error.getMessage() != null ? ": " + error.getMessage() : ""));
    }
}
