package org.example.installsetprobe;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;

public class ProbeActivity extends Activity {
    private static final String TAG = "InstallSetProbe";

    private static native String nativeProbeToken();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        JSONObject out = new JSONObject();
        String displayText = "split execution failed";
        try {
            String featureText = "";
            String featureError = "";
            try {
                Class<?> featureClass = Class.forName(
                        "org.example.installsetprobe.feature.FeatureProbe",
                        true,
                        getClassLoader());
                Method readMethod = featureClass.getMethod("readFeatureText", Context.class);
                Object value = readMethod.invoke(null, this);
                featureText = value == null ? "" : String.valueOf(value).trim();
            } catch (Throwable t) {
                featureError = t.toString();
            }

            String nativeToken = "";
            String nativeError = "";
            try {
                System.loadLibrary("splitprobe");
                nativeToken = nativeProbeToken();
            } catch (Throwable t) {
                nativeError = t.toString();
            }

            ApplicationInfo info = getApplicationInfo();
            JSONArray splitNames = new JSONArray();
            boolean hasFeatureSplit = false;
            boolean hasAbiSplit = false;
            if (info.splitNames != null) {
                String[] sorted = Arrays.copyOf(info.splitNames, info.splitNames.length);
                Arrays.sort(sorted);
                for (String s : sorted) {
                    splitNames.put(s);
                    if ("feature".equals(s)) hasFeatureSplit = true;
                    if ("config.arm64_v8a".equals(s)) hasAbiSplit = true;
                }
            }
            int splitCount = info.splitSourceDirs == null ? 0 : info.splitSourceDirs.length;
            PackageManager pm = getPackageManager();
            String[] requests = pm.getPackageInfo(getPackageName(), PackageManager.GET_PERMISSIONS).requestedPermissions;
            boolean cameraRequested = false;
            boolean expiredRequested = false;
            if (requests != null) {
                for (String request : requests) {
                    cameraRequested |= Manifest.permission.CAMERA.equals(request);
                    expiredRequested |= Manifest.permission.RECORD_AUDIO.equals(request);
                }
            }
            boolean cameraGranted = checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
            boolean expiredGranted = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED;
            boolean expectGrant = getIntent().getBooleanExtra("expectRuntimeGrant", false);

            boolean ok = !featureText.isEmpty()
                    && featureError.isEmpty()
                    && "split-arm64-ok".equals(nativeToken)
                    && hasFeatureSplit
                    && hasAbiSplit
                    && splitCount >= 2
                    && cameraRequested && !expiredRequested && !expiredGranted
                    && (!expectGrant || cameraGranted);
            if (ok) {
                displayText = featureText;
            }
            out.put("ok", ok);
            out.put("featureText", featureText);
            out.put("featureError", featureError);
            out.put("nativeToken", nativeToken);
            out.put("nativeError", nativeError);
            out.put("splitNames", splitNames);
            out.put("splitCount", splitCount);
            out.put("apiQualifiedPermissionRequested", cameraRequested);
            out.put("apiQualifiedPermissionGranted", cameraGranted);
            out.put("expiredPermissionRequested", expiredRequested);
            out.put("expiredPermissionGranted", expiredGranted);
        } catch (Throwable t) {
            try {
                out.put("ok", false);
                out.put("error", t.toString());
            } catch (Throwable ignored) {}
        }

        TextView textView = new TextView(this);
        textView.setId(android.R.id.text1);
        textView.setText(displayText);
        setContentView(textView);

        String json = out.toString();
        Log.i(TAG, "INSTALL_SET_PROBE_RESULT:" + json);
        try {
            File tmp = new File(getFilesDir(), ".result.json.tmp");
            File target = new File(getFilesDir(), "result.json");
            try (FileOutputStream fos = new FileOutputStream(tmp, false)) {
                fos.write(json.getBytes(StandardCharsets.UTF_8));
                fos.flush();
                fos.getFD().sync();
            }
            if (!tmp.renameTo(target)) {
                try (FileOutputStream fos = new FileOutputStream(target, false)) {
                    fos.write(json.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }
                tmp.delete();
            }
        } catch (Throwable t) {
            Log.e(TAG, "write_result_failed", t);
        }
    }
}
