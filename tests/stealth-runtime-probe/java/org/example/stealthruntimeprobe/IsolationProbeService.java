package org.example.stealthruntimeprobe;

import android.app.Service;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;

import org.json.JSONObject;

public final class IsolationProbeService extends Service {
    static final int MSG_PROBE = 1;
    static final int MSG_GRAPHICS = 2;

    private final Messenger messenger = new Messenger(
            new Handler(Looper.getMainLooper(), message -> {
                if (message.replyTo == null) return false;
                if (message.what == MSG_PROBE) {
                    String caseName = message.getData() != null
                            ? message.getData().getString("case", "all")
                            : "all";
                    reply(message.replyTo, MSG_PROBE, handleCoreProbe(caseName));
                    return true;
                }
                if (message.what == MSG_GRAPHICS) {
                    reply(message.replyTo, MSG_GRAPHICS, handleGraphicsProbe());
                    return true;
                }
                return false;
            }));

    private Bundle handleCoreProbe(String caseName) {
        Bundle data = new Bundle();
        try {
            boolean all = caseName == null || caseName.isEmpty() || "all".equals(caseName);
            JSONObject payload = new JSONObject();
            payload.put("native", new JSONObject(ProbeActivity.nativeProbeCase(
                    caseName, "", false)));
            if (all) {
                payload.put("telemetry", new JSONObject(ProbeActivity.nativeTelemetrySample()));
            }

            if (all || "access".equals(caseName)) {
                boolean controlPackageVisible = false;
                boolean controlLauncherVisible = false;
                String packageCheckOutcome;
                try {
                    PackageManager pm = getPackageManager();
                    if (pm == null) {
                        packageCheckOutcome = "PackageManagerNull";
                    } else {
                        pm.getPackageInfo("dev.xenoid.daemon", 0);
                        controlPackageVisible = true;
                        packageCheckOutcome = "Visible";
                    }
                } catch (PackageManager.NameNotFoundException expected) {
                    packageCheckOutcome = "NameNotFoundException";
                } catch (SecurityException restricted) {
                    packageCheckOutcome = "SecurityException";
                } catch (NullPointerException serviceDenied) {
                    packageCheckOutcome = "ServiceDenied";
                }

                if ("NameNotFoundException".equals(packageCheckOutcome)) {
                    try {
                        Intent launcher = new Intent(Intent.ACTION_MAIN)
                                .addCategory(Intent.CATEGORY_LAUNCHER);
                        for (ResolveInfo info : getPackageManager().queryIntentActivities(launcher, 0)) {
                            if (info.activityInfo != null
                                    && "dev.xenoid.daemon".equals(info.activityInfo.packageName)) {
                                controlLauncherVisible = true;
                                break;
                            }
                        }
                    } catch (SecurityException | NullPointerException ignored) {
                    }
                }

                payload.put("controlPackageVisible", controlPackageVisible);
                payload.put("controlLauncherVisible", controlLauncherVisible);
                payload.put("packageCheckOutcome", packageCheckOutcome);
            }

            data.putBoolean("ok", true);
            data.putString("payload", payload.toString());
        } catch (Throwable error) {
            data.putBoolean("ok", false);
            data.putString("error", error.getClass().getSimpleName()
                    + (error.getMessage() != null ? ": " + error.getMessage() : ""));
        }
        return data;
    }

    private Bundle handleGraphicsProbe() {
        Bundle data = new Bundle();
        try {
            data.putBoolean("ok", true);
            data.putString("graphics", ProbeActivity.nativeGraphicsProbe());
        } catch (Throwable error) {
            data.putBoolean("ok", false);
            data.putString("error", error.getClass().getSimpleName()
                    + (error.getMessage() != null ? ": " + error.getMessage() : ""));
        }
        return data;
    }

    private static void reply(Messenger target, int what, Bundle data) {
        Message response = Message.obtain(null, what);
        response.setData(data);
        try {
            target.send(response);
        } catch (Exception ignored) {
        }
    }

    @Override
    public IBinder onBind(Intent intent) {
        return messenger.getBinder();
    }
}
