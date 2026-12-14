package dev.xenoid.daemon;

import android.os.BatteryManager;
import android.content.Context;
import android.system.Os;
import org.json.JSONObject;
import org.json.JSONException;
import org.json.JSONArray;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class DeviceProfileManager {
    private static final SecureRandom RNG = new SecureRandom();
    private static final String IMEI_TAC = "35180461"; // Pixel 6 Pro (G8V0U) Type Allocation Code
    // Framebuffer minima and WindowManager's 2x limit on the managed 1440x3120 display.
    private static final int MIN_DISPLAY_WIDTH = 320;
    private static final int MIN_DISPLAY_HEIGHT = 480;
    private static final int MAX_DISPLAY_WIDTH = 2 * 1440;
    private static final int MAX_DISPLAY_HEIGHT = 2 * 3120;
    // Android 13 IBatteryPropertiesRegistrar transaction 2 requests an update;
    // its one-way result is not evidence that Health or BatteryService updated.
    private static final String BATTERY_HEALTH_REFRESH =
        "/system/bin/service call batteryproperties 2 >/dev/null";
    private static final int BATTERY_READBACK_TIMEOUT_MS = 5000;
    private static final String BATTERY_KERNEL_SAMPLE =
            "cat /sys/class/power_supply/battery/uevent; "
            + "for charger in ac usb wireless; do printf '%s=' \"$charger\"; "
            + "cat /sys/class/power_supply/gs101-\"$charger\"/online; done; ";
    private static final String BATTERY_READBACK = "set -eu; " + BATTERY_KERNEL_SAMPLE
            + "for property in " + BatteryManager.BATTERY_PROPERTY_CAPACITY
            + " " + BatteryManager.BATTERY_PROPERTY_STATUS
            + " " + BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER
            + " " + BatteryManager.BATTERY_PROPERTY_CURRENT_NOW + "; do echo ---; "
            + "/system/bin/service call batteryproperties 1 i32 \"$property\"; done; "
            + "echo ---; /system/bin/dumpsys -t 1 battery; echo ---; " + BATTERY_KERNEL_SAMPLE;
    // The successful getProperty reply contains five 32-bit words on API 33
    // (no exception, return code 0, parcelable present, low and high valueLong)
    // and an optional trailing nullable string word (ffffffff) on API 34+.
    private static final Pattern BATTERY_PROPERTY_REPLY = Pattern.compile(
            "Result: Parcel\\(\\s*0x00000000: 00000000 00000000 00000001 ([0-9a-f]{8}) +'.{16}'"
            + "\\s*0x00000010: ([0-9a-f]{8})(?: [0-9a-f]{8})* +'.{16}'\\s*\\)");
    private static final Pattern BATTERY_SECTION = Pattern.compile("^---$", Pattern.MULTILINE);
    private static final List<String> BATTERY_STATUS_TEXT = Arrays.asList(
            "Unknown", "Charging", "Discharging", "Not charging", "Full");
    private static final List<String> BATTERY_HEALTH_TEXT = Arrays.asList(
            "Unknown", "Good", "Overheat", "Dead", "Over voltage", "Unspecified failure", "Cold");

    interface Ops {
        default Map<String,Object> exec(String command) {
            return exec(command, RootHelper.DEFAULT_EXEC_TIMEOUT_MS);
        }
        Map<String,Object> exec(String command, int timeoutMs);
        Map<String,Object> inputReload();
        Map<String,Object> stageEffectiveProfile(Context context, JSONObject profile) throws Exception;
    }

    private static final Ops DEFAULT_OPS = new Ops() {
        @Override public Map<String,Object> exec(String command, int timeoutMs) {
            return RootHelper.exec(command, timeoutMs);
        }
        @Override public Map<String,Object> inputReload() {
            return RootHelper.inputReload();
        }
        @Override public Map<String,Object> stageEffectiveProfile(Context context, JSONObject profile)
                throws Exception {
            return DeviceProfileManager.stageEffectiveProfile(context, profile);
        }
    };

    static Map<String,Object> apply(Context context, String rawJson, boolean regenerateUnique) {
        return apply(context, rawJson, regenerateUnique, false, DEFAULT_OPS);
    }

    static Map<String,Object> apply(
            Context context, String rawJson, boolean regenerateUnique, boolean validateOnly) {
        return apply(context, rawJson, regenerateUnique, validateOnly, DEFAULT_OPS);
    }

    static Map<String,Object> apply(
            Context context,
            String rawJson,
            boolean regenerateUnique,
            boolean validateOnly,
            Ops ops) {
        Ops effectiveOps = ops != null ? ops : DEFAULT_OPS;
        boolean effectiveRegenerate = !validateOnly && regenerateUnique;
        Map<String,Object> out = new LinkedHashMap<>();
        List<Object> actions = new ArrayList<>();
        try {
            JSONObject req = new JSONObject(rawJson == null || rawJson.length() == 0 ? "{}" : rawJson);
            JSONObject supplied = req.optJSONObject("profile");
            if (supplied == null) supplied = req;
            JSONObject profile = new JSONObject(supplied.toString());
            if (!"dev.xenoid.fingerprint/v1".equals(profile.optString("schema", ""))) {
                throw new IllegalArgumentException("device_profile_schema_invalid");
            }

            /* Stage A: Validate every section completely before mutating any state. */
            JSONObject hardware = profile.optJSONObject("hardware_profile");
            if (profile.has("network") || profile.has("locale") || profile.has("timezone")
                    || (hardware != null && (hardware.has("mac") || hardware.has("wifi_mac")))) {
                throw new IllegalArgumentException("location_identity_owned");
            }
            JSONObject battery = profile.optJSONObject("battery");
            validateBatteryProfile(battery);
            Map<String,String> stagedFiles = new LinkedHashMap<>(prepareHardwareProfile(profile));

            JSONObject build = profile.optJSONObject("build");
            if (build == null) throw new IllegalArgumentException("build_profile_required");
            requiredString(build, "brand");
            requiredString(build, "manufacturer");
            String expectedModel = requiredString(build, "model");
            requiredString(build, "device");
            requiredString(build, "product");
            String expectedFingerprint = requiredString(build, "fingerprint");
            requiredString(build, "hardware");
            requiredString(build, "board");
            requiredString(build, "platform");
            requiredString(build, "soc_manufacturer");
            requiredString(build, "soc_model");
            requiredString(build, "bootloader");
            requiredString(build, "security_patch");
            requiredString(build, "first_api_level");
            requiredString(build, "sku");
            String expectedBuildId = requiredString(build, "id");
            requiredString(build, "incremental");
            requiredString(build, "release");
            requiredString(build, "sdk");
            requiredString(build, "description");
            requiredString(build, "tags");
            requiredString(build, "type");
            requiredString(build, "abi");
            requiredString(build, "abilist");
            requiredNullableEmptyString(build, "abilist32");
            requiredString(build, "abilist64");
            requiredString(build, "bionic_arch");
            requiredString(build, "dalvik_isa_arm64");
            requiredNullableEmptyString(build, "dalvik_isa_arm");

            if (!profile.has("display") || profile.isNull("display")) {
                throw new IllegalArgumentException("display_profile_required");
            }
            JSONObject display = profile.optJSONObject("display");
            if (display == null) {
                throw new IllegalArgumentException("display_profile_invalid");
            }
            long widthVal = requiredLong(display, "width", MIN_DISPLAY_WIDTH, MAX_DISPLAY_WIDTH);
            long heightVal = requiredLong(display, "height", MIN_DISPLAY_HEIGHT, MAX_DISPLAY_HEIGHT);
            long densityDpiVal = requiredLong(display, "densityDpi", 72, 2000);
            long physicalPpiVal = requiredLong(display, "physicalPpi", 1, 2000);
            long defaultRefreshVal = requiredLong(display, "defaultRefreshRateHz", 60, 120);
            long peakRefreshVal = requiredLong(display, "peakRefreshRateHz", defaultRefreshVal, 120);
            if ((defaultRefreshVal != 60 && defaultRefreshVal != 90 && defaultRefreshVal != 120)
                    || (peakRefreshVal != 60 && peakRefreshVal != 90 && peakRefreshVal != 120)) {
                throw new IllegalArgumentException("display_refresh_rate_unsupported");
            }
            validateDisplayExtras(display);
            String displayWidth = String.valueOf(widthVal);
            String displayHeight = String.valueOf(heightVal);
            String displayDensityDpi = String.valueOf(densityDpiVal);
            stagedFiles.put("display_width", displayWidth);
            stagedFiles.put("display_height", displayHeight);
            stagedFiles.put("display_density_dpi", displayDensityDpi);
            stagedFiles.put("display_physicalPpi", String.valueOf(physicalPpiVal));
            stagedFiles.put("display_defaultRefreshRateHz", String.valueOf(defaultRefreshVal));
            stagedFiles.put("display_peakRefreshRateHz", String.valueOf(peakRefreshVal));
            if (display.has("fbName") && !display.isNull("fbName")) {
                stagedFiles.put("display_fb_name", requiredString(display, "fbName"));
            }
            stagedFiles.put("input_width", displayWidth);
            stagedFiles.put("input_height", displayHeight);
            stagedFiles.put("device_manufacturer", requiredString(build, "manufacturer"));
            stagedFiles.put("device_model", expectedModel);
            stagedFiles.put("device_hardware", requiredString(build, "hardware"));
            stagedFiles.put("device_platform", requiredString(build, "platform"));
            stagedFiles.put("device_sku", requiredString(build, "sku"));
            JSONObject kernel = profile.optJSONObject("kernel");
            String kernelTty = (kernel != null && kernel.has("tty") && !kernel.isNull("tty"))
                    ? requiredString(kernel, "tty")
                    : ((build.has("kernel_tty") && !build.isNull("kernel_tty"))
                        ? requiredString(build, "kernel_tty") : null);
            if (kernelTty != null) {
                stagedFiles.put("kernel_tty", kernelTty);
            }
            String kernelVerDate = null;
            if (kernel != null && kernel.has("version") && !kernel.isNull("version")) {
                String kver = requiredString(kernel, "version");
                String prefix = "#1 SMP PREEMPT ";
                kernelVerDate = kver.startsWith(prefix) ? kver.substring(prefix.length()) : kver;
            } else if (build.has("kernel_version_date") && !build.isNull("kernel_version_date")) {
                kernelVerDate = requiredString(build, "kernel_version_date");
            }
            if (kernelVerDate != null && !kernelVerDate.isEmpty()) {
                stagedFiles.put("kernel_version_date", kernelVerDate);
            }

            if (!profile.has("input") || profile.isNull("input")) {
                throw new IllegalArgumentException("input_profile_required");
            }
            JSONObject input = profile.optJSONObject("input");
            if (input == null) throw new IllegalArgumentException("input_profile_invalid");
            stagedFiles.put("input_name", requiredString(input, "name"));
            stagedFiles.put("input_busType", String.valueOf(requiredLong(input, "busType", 0, 65535)));
            stagedFiles.put("input_vendorId", String.valueOf(requiredLong(input, "vendorId", 0, 65535)));
            stagedFiles.put("input_productId", String.valueOf(requiredLong(input, "productId", 0, 65535)));
            stagedFiles.put("input_version", String.valueOf(requiredLong(input, "version", 0, 65535)));
            for (String axis : new String[]{"x", "y", "pressure", "trackingId"}) {
                JSONObject values = input.optJSONObject(axis);
                if (values == null) {
                    throw new IllegalArgumentException("input_axis_required:" + axis);
                }
                int maximum = "pressure".equals(axis) ? 65535 : 1000000;
                long axisMin = requiredLong(values, "minimum", 0, maximum - 1);
                long axisMax = requiredLong(values, "maximum", axisMin + 1, maximum);
                stagedFiles.put("input_" + axis + "_minimum", String.valueOf(axisMin));
                stagedFiles.put("input_" + axis + "_maximum", String.valueOf(axisMax));
            }

            if (profile.has("ids") && !profile.isNull("ids") && profile.optJSONObject("ids") == null) {
                throw new IllegalArgumentException("ids_profile_invalid");
            }
            JSONObject ids = profile.optJSONObject("ids");
            if (ids == null) ids = new JSONObject();
            validateSuppliedIds(ids);

            if (profile.has("usb") && !profile.isNull("usb") && profile.optJSONObject("usb") == null) {
                throw new IllegalArgumentException("usb_profile_invalid");
            }
            JSONObject usb = profile.optJSONObject("usb");
            if (usb != null) {
                if (usb.has("serial") && !usb.isNull("serial")) {
                    String usbSerial = requiredNullableEmptyString(usb, "serial").trim();
                    if (usbSerial.length() > 0 && !"REGENERATE".equals(usbSerial)
                            && !usbSerial.matches("[A-Za-z0-9][A-Za-z0-9._-]{5,31}")) {
                        throw new IllegalArgumentException("serial_invalid");
                    }
                }
                for (String usbKey : new String[]{"manufacturer", "product", "vendor_id", "product_id"}) {
                    if (usb.has(usbKey) && !usb.isNull(usbKey)) {
                        stagedFiles.put("usb_" + usbKey, requiredNullableEmptyString(usb, usbKey));
                    }
                }
            }

            Map<String,String> persistProps = new LinkedHashMap<>();
            Map<String,String> batteryKernelParams = new LinkedHashMap<>();
            Iterator<String> batteryKeys = battery.keys();
            while (batteryKeys.hasNext()) {
                String key = batteryKeys.next();
                String stageKey = "battery_" + key.replace('/', '_').replace('.', '_');
                if (!stageKey.matches("[A-Za-z0-9._-]+")) {
                    throw new IllegalArgumentException("profile_stage_key_invalid:" + stageKey);
                }
                String value = requiredNullableEmptyString(battery, key);
                stagedFiles.put(stageKey, value);
                persistProps.put("persist.xenoid.battery_" + key.replace('.', '_'), value);
                String param = batteryKernelParameter(key);
                if (param != null) batteryKernelParams.put(param, value);
            }

            if (profile.has("thermal") && !profile.isNull("thermal")
                    && profile.optJSONObject("thermal") == null) {
                throw new IllegalArgumentException("thermal_profile_invalid");
            }
            JSONObject thermal = profile.optJSONObject("thermal");
            if (thermal != null) {
                Iterator<String> keys = thermal.keys();
                while (keys.hasNext()) {
                    String k = keys.next();
                    Object v = thermal.opt(k);
                    String zone = k.replace("zone", "").replace("thermal_zone", "")
                            .replaceAll("[^0-9]", "");
                    if (zone.length() == 0) zone = "0";
                    if (v instanceof JSONObject) {
                        JSONObject z = (JSONObject) v;
                        if (z.has("temp") && !z.isNull("temp")) {
                            long tempVal = requiredLong(z, "temp", -100000, 200000);
                            stagedFiles.put("thermal_zone" + zone + "_temp", String.valueOf(tempVal));
                        }
                        if (z.has("type") && !z.isNull("type")) {
                            stagedFiles.put("thermal_zone" + zone + "_type", requiredString(z, "type"));
                        }
                    } else if (v != null && v != JSONObject.NULL) {
                        long tempVal = requiredLong(thermal, k, -100000, 200000);
                        stagedFiles.put("thermal_zone" + zone + "_temp", String.valueOf(tempVal));
                    }
                }
            }

            for (String stageKey : stagedFiles.keySet()) {
                if (!stageKey.matches("[A-Za-z0-9._-]+")) {
                    throw new IllegalArgumentException("profile_stage_key_invalid:" + stageKey);
                }
            }
            int candidateBytes = profile.toString().getBytes(StandardCharsets.UTF_8).length;
            if (candidateBytes == 0 || candidateBytes > 256 * 1024) {
                throw new IllegalArgumentException("effective_profile_size_invalid");
            }

            if (validateOnly) {
                out.put("ok", true);
                out.put("validated", true);
                out.put("valid", true);
                out.put("validateOnly", true);
                out.put("regenerateUnique", false);
                out.put("actions", actions);
                return out;
            }

            /* Stage B: Resolve concrete unique IDs into the exact candidate before
             * any mutation so effective.json captures the exact target state. */
            JSONObject radioObj = profile.optJSONObject("radio");
            String profileTac = radioObj != null ? radioObj.optString("imeiTac", IMEI_TAC) : IMEI_TAC;
            Map<String,String> generated = effectiveRegenerate ? generatedUnique(profileTac) : Collections.emptyMap();
            for (Map.Entry<String,String> entry : generated.entrySet()) {
                ids.put(entry.getKey(), entry.getValue());
            }
            if (usb != null && generated.containsKey("serial")) {
                usb.put("serial", generated.get("serial"));
            }
            String[] uniqueKeys = new String[]{"android_id", "boot_id", "serial", "imei", "imeisv"};
            for (String key : uniqueKeys) {
                String value = ids.optString(key, null);
                if (value == null || value.length() == 0 || "REGENERATE".equals(value)) {
                    String existing = readExistingStagedValue(key, effectiveOps);
                    if (existing != null && existing.length() > 0
                            && !"REGENERATE".equals(existing)) {
                        ids.put(key, existing);
                    }
                }
            }
            profile.put("ids", ids);
            if (usb != null) {
                String resolvedSerial = ids.optString("serial", null);
                if (usb.has("serial") && !usb.isNull("serial")) {
                    String usbSerial = String.valueOf(usb.opt("serial")).trim();
                    if (("REGENERATE".equals(usbSerial) || usbSerial.length() == 0)
                            && resolvedSerial != null && resolvedSerial.length() > 0
                            && !"REGENERATE".equals(resolvedSerial)) {
                        usb.put("serial", resolvedSerial);
                    } else if (!"REGENERATE".equals(usbSerial) && usbSerial.length() > 0) {
                        ids.put("serial", usbSerial);
                    }
                }
            }

            String androidId = concreteUniqueValue(ids, "android_id");
            String bootId = concreteUniqueValue(ids, "boot_id");
            String serial = concreteUniqueValue(ids, "serial");
            String imei = concreteUniqueValue(ids, "imei");
            String imeisv = concreteUniqueValue(ids, "imeisv");
            if (androidId != null) stagedFiles.put("android_id", androidId);
            if (bootId != null) stagedFiles.put("boot_id", bootId);
            if (serial != null) stagedFiles.put("serial", serial);
            if (imei != null) stagedFiles.put("imei", imei);
            if (imeisv != null) stagedFiles.put("imeisv", imeisv);
            if (bootId != null) persistProps.put("persist.xenoid.boot_id", bootId);
            if (imei != null) persistProps.put("persist.xenoid.radio.imei", imei);
            if (imeisv != null) persistProps.put("persist.xenoid.radio.imeisv", imeisv);

            int finalBytes = profile.toString().getBytes(StandardCharsets.UTF_8).length;
            if (finalBytes == 0 || finalBytes > 256 * 1024) {
                throw new IllegalArgumentException("effective_profile_size_invalid");
            }

            /* Stage C: Durably persist the exact concrete candidate to effective.json
             * FIRST before any leaf-file, SettingsProvider, prop, kmod, wm, or consumer
             * mutations so pre-publish failures perform zero partial writes and
             * post-publish failures resume deterministically via `up`. */
            Map<String,Object> effectiveStage = effectiveOps.stageEffectiveProfile(context, profile);
            actions.add(effectiveStage);
            if (effectiveStage == null || !Boolean.TRUE.equals(effectiveStage.get("ok"))) {
                throw new IllegalStateException("effective_profile_publish_failed");
            }
            actions.add(stageProfileFiles(stagedFiles, effectiveOps));
            if (androidId != null) {
                Map<String,Object> aidAction = applySecureAndroidId(androidId, effectiveOps);
                actions.add(aidAction);
                if (aidAction == null || !Boolean.TRUE.equals(aidAction.get("ok"))) {
                    throw new IllegalStateException("android_id_apply_failed");
                }
            }
            actions.add(applyRuntimePropsAndParams(persistProps, batteryKernelParams, effectiveOps));
            Map<String,Object> wm = applyDisplayWmMetrics(
                    displayWidth, displayHeight, displayDensityDpi, effectiveOps);
            actions.add(wm);
            if (wm == null || !Boolean.TRUE.equals(wm.get("ok"))) {
                throw new IllegalStateException("display_metrics_apply_failed");
            }

            StringBuilder propAreaCmd = new StringBuilder("set -eu; ");
            if (serial != null) {
                String quotedSerial = RootHelper.shellQuote(serial);
                propAreaCmd.append("[ -n \"$(getprop ro.serialno)\" ] || setprop ro.serialno ")
                        .append(quotedSerial).append("; ")
                        .append("[ -n \"$(getprop ro.boot.serialno)\" ] || setprop ro.boot.serialno ")
                        .append(quotedSerial).append("; ");
            }
            propAreaCmd.append("test -x /system/bin/xenoid-prop-area"
                    + " && /system/bin/xenoid-prop-area --identity"
                    + " >/data/local/tmp/xenoid-prop-area.log 2>&1");
            Map<String,Object> propArea = effectiveOps.exec(propAreaCmd.toString());
            actions.add(propArea);
            if (propArea == null || !Boolean.TRUE.equals(propArea.get("ok"))) {
                throw new IllegalStateException("profile_prop_area_apply_failed");
            }
            Map<String,Object> propAreaReadback = verifyPropAreaReadback(
                    expectedModel, expectedFingerprint, expectedBuildId, serial, effectiveOps);
            actions.add(propAreaReadback);
            if (propAreaReadback == null || !Boolean.TRUE.equals(propAreaReadback.get("ok"))) {
                throw new IllegalStateException("profile_prop_area_readback_failed");
            }

            Map<String,Object> inputReload = effectiveOps.inputReload();
            actions.add(inputReload);
            if (inputReload == null || !Boolean.TRUE.equals(inputReload.get("ok"))) {
                throw new IllegalStateException("input_driver_reload_failed");
            }

            Map<String,Object> overlay = effectiveOps.exec(
                    "test -x /system/bin/xenoid-overlay-helper"
                    + " && /system/bin/xenoid-overlay-helper apply"
                    + " >/data/local/tmp/xenoid-overlay.log 2>&1");
            actions.add(overlay);
            if (overlay == null || !Boolean.TRUE.equals(overlay.get("ok"))) {
                throw new IllegalStateException("profile_overlay_apply_failed");
            }
            Map<String,Object> overlayStatus = effectiveOps.exec(
                    "test -x /system/bin/xenoid-overlay-helper"
                    + " && /system/bin/xenoid-overlay-helper status-json");
            actions.add(overlayStatus);
            if (!isOverlayStatusJsonOk(overlayStatus)) {
                throw new IllegalStateException("profile_overlay_status_failed");
            }

            Map<String,Object> batteryHealth = effectiveOps.exec(BATTERY_HEALTH_REFRESH, 1000);
            actions.add(batteryHealth);
            if (batteryHealth == null || !Boolean.TRUE.equals(batteryHealth.get("ok"))) {
                throw new IllegalStateException("battery_health_refresh_failed");
            }
            boolean batteryVerified = verifyBatteryHealthReadback(battery, effectiveOps);
            Map<String,Object> batteryProof = new LinkedHashMap<>();
            batteryProof.put("operation", "verifyBatteryHealthReadback");
            batteryProof.put("ok", batteryVerified);
            actions.add(batteryProof);
            if (!batteryVerified) {
                throw new IllegalStateException("battery_health_readback_failed");
            }

            out.put("ok", true);
            out.put("accepted", true);
            out.put("regenerateUnique", effectiveRegenerate);
            out.put("generated", generated);
            out.put("actions", actions);
            out.put("note", "Validated profile, staged atomically, converged canonical prop-area, reloaded uinput, refreshed overlay and Health telemetry, and verified readback.");
        } catch (Exception e) {
            out.put("ok", false);
            out.put("accepted", false);
            if (validateOnly) {
                out.put("validated", false);
                out.put("regenerateUnique", false);
            }
            out.put("error", "profile_field_apply_failed");
            String detail = safeErrorDetail(e);
            out.put("errorCode", detail);
            out.put("detail", detail);
            out.put("actions", actions);
        }
        return out;
    }

    private static String safeErrorDetail(Exception e) {
        String message = e != null ? e.getMessage() : null;
        if (message != null && message.matches("[A-Za-z0-9_.:-]{1,80}")) {
            return message;
        }
        return "profile_field_apply_failed";
    }

    private static Map<String,Object> verifyPropAreaReadback(
            String model, String fingerprint, String buildId, String serial, Ops ops) {
        StringBuilder cmd = new StringBuilder("set -eu; ");
        cmd.append("[ \"$(getprop ro.product.model)\" = ")
                .append(RootHelper.shellQuote(model)).append(" ]; ");
        cmd.append("[ \"$(getprop ro.build.fingerprint)\" = ")
                .append(RootHelper.shellQuote(fingerprint)).append(" ]; ");
        cmd.append("[ \"$(getprop ro.build.id)\" = ")
                .append(RootHelper.shellQuote(buildId)).append(" ]");
        if (serial != null) {
            String quotedSerial = RootHelper.shellQuote(serial);
            cmd.append("; [ \"$(getprop ro.serialno)\" = ")
                    .append(quotedSerial).append(" ]")
                    .append("; [ \"$(getprop ro.boot.serialno)\" = ")
                    .append(quotedSerial).append(" ]");
        }
        return ops.exec(cmd.toString());
    }

    private static boolean verifyBatteryHealthReadback(JSONObject battery, Ops ops)
            throws JSONException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(BATTERY_READBACK_TIMEOUT_MS);
        while (true) {
            long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
            if (remainingMs < RootHelper.MIN_TIMEOUT_MS) return false;
            Map<String,Object> read = ops.exec(BATTERY_READBACK, (int) remainingMs);
            if (read == null || !Boolean.TRUE.equals(read.get("ok"))
                    || !(read.get("stdout") instanceof String)
                    || System.nanoTime() >= deadline) return false;
            String[] sections = BATTERY_SECTION.split((String) read.get("stdout"), -1);
            if (sections.length != 7) return false;
            try {
                // The telemetry ticker can publish between the Health reads.
                // Wait for the asynchronous BatteryService callback and compare
                // both consumers only with a stable kernel sample.
                if (sections[0].trim().equals(sections[6].trim())
                        && batteryHealthMatches(battery, sections)) return true;
            } catch (IllegalArgumentException malformed) {
                return false;
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    private static boolean batteryHealthMatches(JSONObject battery, String[] sections)
            throws JSONException {
        Map<String,String> kernel = batteryFields(sections[0], "=");
        long healthLevel = batteryPropertyValue(sections[1]);
        long healthStatus = batteryPropertyValue(sections[2]);
        long healthCounter = batteryPropertyValue(sections[3]);
        long healthCurrent = batteryPropertyValue(sections[4]);
        String header = "Current Battery Service state:\n";
        String dump = sections[5].trim();
        if (!dump.startsWith(header)) throw new IllegalArgumentException();
        // BatteryService dumps (UPDATES STOPPED ...) as a separate, non-field
        // line when a test override is set. Such a dump cannot prove convergence.
        Map<String,String> consumer = batteryFields(dump.substring(header.length()), ": ");

        int level = Integer.parseInt(kernel.get("POWER_SUPPLY_CAPACITY"));
        int status = BATTERY_STATUS_TEXT.indexOf(kernel.get("POWER_SUPPLY_STATUS")) + 1;
        int voltageUv = Integer.parseInt(kernel.get("POWER_SUPPLY_VOLTAGE_NOW"));
        int temperature = Integer.parseInt(kernel.get("POWER_SUPPLY_TEMP"));
        int scale = battery.getInt("scale");
        boolean present = battery.getInt("present") == 1;
        int health = battery.getInt("health");
        String technology = battery.getString("technology");
        long fullUah = battery.getLong("chargeFullUah");
        boolean ac = batteryOnline(kernel.get("ac"));
        boolean usb = batteryOnline(kernel.get("usb"));
        boolean wireless = batteryOnline(kernel.get("wireless"));
        int plugged = (ac ? BatteryManager.BATTERY_PLUGGED_AC : 0)
                | (usb ? BatteryManager.BATTERY_PLUGGED_USB : 0)
                | (wireless ? BatteryManager.BATTERY_PLUGGED_WIRELESS : 0);
        if (level < 0 || level > scale || status == 0 || voltageUv % 1000 != 0
                || !"battery".equals(kernel.get("POWER_SUPPLY_NAME"))
                || !BATTERY_HEALTH_TEXT.get(health - 1).equals(kernel.get("POWER_SUPPLY_HEALTH"))
                || !(present ? "1" : "0").equals(kernel.get("POWER_SUPPLY_PRESENT"))
                || !technology.equals(kernel.get("POWER_SUPPLY_TECHNOLOGY"))
                || !batteryFieldEquals(kernel, "POWER_SUPPLY_CHARGE_FULL", fullUah)
                || !batteryFieldEquals(kernel, "POWER_SUPPLY_CHARGE_FULL_DESIGN",
                        battery.getLong("chargeFullDesignUah"))) return false;

        // The overlay's BOOTTIME model changes level, status, charger,
        // voltage and temperature for active batteries. The profile's values
        // seed that model; exact equality applies only when it is inactive.
        int seedStatus = battery.getInt("status");
        boolean dynamic = present && (seedStatus == BatteryManager.BATTERY_STATUS_CHARGING
                || seedStatus == BatteryManager.BATTERY_STATUS_DISCHARGING);
        if (!dynamic && (level != battery.getInt("level") || status != seedStatus
                || plugged != battery.getInt("plugged") || voltageUv / 1000 != battery.getInt("voltage")
                || temperature != battery.getInt("temperature"))) return false;

        long counter = fullUah * level / scale;
        return healthLevel == level && healthStatus == status && healthCounter == counter
                && batteryFieldEquals(kernel, "POWER_SUPPLY_CHARGE_COUNTER", counter)
                && batteryFieldEquals(kernel, "POWER_SUPPLY_CURRENT_NOW", healthCurrent)
                && batteryFieldEquals(consumer, "level", level)
                && batteryFieldEquals(consumer, "scale", scale)
                && batteryFieldEquals(consumer, "status", status)
                && batteryFieldEquals(consumer, "health", health)
                && batteryFieldEquals(consumer, "voltage", voltageUv / 1000)
                && batteryFieldEquals(consumer, "temperature", temperature)
                && batteryFieldEquals(consumer, "Charge counter", counter)
                && technology.equals(consumer.get("technology"))
                && Boolean.toString(present).equals(consumer.get("present"))
                && Boolean.toString(ac).equals(consumer.get("AC powered"))
                && Boolean.toString(usb).equals(consumer.get("USB powered"))
                && Boolean.toString(wireless).equals(consumer.get("Wireless powered"));
    }

    private static Map<String,String> batteryFields(String text, String delimiter) {
        Map<String,String> fields = new HashMap<>();
        for (String line : text.trim().split("\n")) {
            int separator = line.indexOf(delimiter);
            if (separator <= 0 || fields.put(line.substring(0, separator).trim(),
                    line.substring(separator + delimiter.length()).trim()) != null) {
                throw new IllegalArgumentException();
            }
        }
        return fields;
    }

    private static boolean batteryFieldEquals(Map<String,String> fields, String key, long value) {
        return Long.toString(value).equals(fields.get(key));
    }

    private static boolean batteryOnline(String value) {
        if ("1".equals(value)) return true;
        if ("0".equals(value)) return false;
        throw new IllegalArgumentException();
    }

    private static long batteryPropertyValue(String reply) {
        Matcher words = BATTERY_PROPERTY_REPLY.matcher(reply.trim());
        if (!words.matches()) throw new IllegalArgumentException();
        return Long.parseLong(words.group(1), 16) | (Long.parseLong(words.group(2), 16) << 32);
    }

    private static boolean isOverlayStatusJsonOk(Map<String,Object> status) {
        if (status == null || !Boolean.TRUE.equals(status.get("ok"))) {
            return false;
        }
        Object rawStdout = status.get("stdout");
        if (rawStdout == null) return false;
        String text = String.valueOf(rawStdout).trim();
        if (text.isEmpty()) return false;
        try {
            JSONObject parsed = new JSONObject(text);
            return parsed.optBoolean("ok", false)
                    && parsed.optInt("expectedCount", 0) > 0
                    && parsed.optInt("missingCount", 1) == 0
                    && parsed.optInt("duplicateCount", 1) == 0;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static Map<String,Object> applyDisplayWmMetrics(
            String width, String height, String densityDpi, Ops ops) {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("field", "display.metrics");
        out.put("value", width + "x" + height + "@" + densityDpi);
        Map<String,Object> execRes = ops.exec(displayWmCommand(width, height, densityDpi));
        List<Object> wmActions = new ArrayList<>();
        wmActions.add(execRes);
        out.put("actions", wmActions);
        boolean ok = execRes != null && Boolean.TRUE.equals(execRes.get("ok"));
        out.put("ok", ok);
        out.put("applied", ok);
        return out;
    }

    private static String displayWmCommand(String width, String height, String densityDpi) {
        String size = RootHelper.shellQuote(width + "x" + height);
        String density = RootHelper.shellQuote(densityDpi);
        return "wm size " + size + " && wm density " + density
                + " && actual_size=$(wm size | tail -n 1) && [ \"${actual_size##* }\" = " + size + " ]"
                + " && actual_density=$(wm density | tail -n 1) && [ \"${actual_density##* }\" = " + density + " ]";
    }

    private static String concreteUniqueValue(JSONObject ids, String key) {
        String value = ids.optString(key, null);
        if (value == null || value.length() == 0 || "REGENERATE".equals(value)) {
            return null;
        }
        return value;
    }

    private static String readExistingStagedValue(String key, Ops ops) {
        Map<String,Object> read = ops.exec(
                "cat /data/local/tmp/xenoid-profile/" + key + " 2>/dev/null || true");
        if (read == null || !Boolean.TRUE.equals(read.get("ok"))) return null;
        Object stdout = read.get("stdout");
        if (stdout == null) return null;
        String value = String.valueOf(stdout).trim();
        return value.isEmpty() ? null : value;
    }

    private static Map<String,Object> applySecureAndroidId(String value, Ops ops) {
        return ops.exec(
                "v=" + RootHelper.shellQuote(value) + "; i=0; "
                + "while [ $i -lt 3 ]; do settings put secure android_id \"$v\"; "
                + "cur=$(settings get secure android_id 2>/dev/null); "
                + "[ \"$cur\" = \"$v\" ] && exit 0; i=$((i+1)); sleep 1; done; "
                + "echo android_id_readback_mismatch >&2; exit 1");
    }

    private static Map<String,Object> applyRuntimePropsAndParams(
            Map<String,String> persistProps,
            Map<String,String> batteryKernelParams,
            Ops ops) throws Exception {
        List<Object> writes = new ArrayList<>();
        String base = "set -eu;";
        StringBuilder command = new StringBuilder(base);
        for (Map.Entry<String,String> entry : persistProps.entrySet()) {
            String fragment = " setprop " + RootHelper.shellQuote(entry.getKey())
                    + " " + RootHelper.shellQuote(entry.getValue()) + ";";
            if (command.length() + fragment.length() > 700) {
                Map<String,Object> write = ops.exec(command.toString());
                writes.add(write);
                if (write == null || !Boolean.TRUE.equals(write.get("ok"))) {
                    throw new IllegalStateException("profile_persist_prop_apply_failed");
                }
                command.setLength(0);
                command.append(base);
            }
            command.append(fragment);
        }
        for (Map.Entry<String,String> entry : batteryKernelParams.entrySet()) {
            String path = "/sys/module/xenoid_kmod/parameters/" + entry.getKey();
            String fragment = " (test ! -e " + RootHelper.shellQuote(path)
                    + " || printf %s " + RootHelper.shellQuote(entry.getValue() + "\n")
                    + " > " + RootHelper.shellQuote(path) + ");";
            if (command.length() + fragment.length() > 700) {
                Map<String,Object> write = ops.exec(command.toString());
                writes.add(write);
                if (write == null || !Boolean.TRUE.equals(write.get("ok"))) {
                    throw new IllegalStateException("battery_profile_apply_failed");
                }
                command.setLength(0);
                command.append(base);
            }
            command.append(fragment);
        }
        if (command.length() > base.length()) {
            Map<String,Object> write = ops.exec(command.toString());
            writes.add(write);
            if (write == null || !Boolean.TRUE.equals(write.get("ok"))) {
                throw new IllegalStateException("profile_runtime_params_apply_failed");
            }
        }
        Map<String,Object> action = new LinkedHashMap<>();
        action.put("ok", true);
        action.put("operation", "applyRuntimePropsAndParams");
        action.put("propCount", persistProps.size());
        action.put("kernelParamCount", batteryKernelParams.size());
        action.put("writes", writes);
        return action;
    }

    private static Map<String,String> prepareHardwareProfile(JSONObject profile) throws Exception {
        JSONObject cpu = profile.optJSONObject("cpu");
        if (cpu == null) throw new IllegalArgumentException("cpu_profile_required");
        String implementer = requiredString(cpu, "implementer");
        if (!implementer.matches("0x[0-9A-Fa-f]{1,8}")) {
            throw new IllegalArgumentException("cpu_implementer_invalid");
        }
        JSONArray cores = cpu.optJSONArray("cores");
        if (cores == null || (cores.length() != 8 && cores.length() != 9)) {
            throw new IllegalArgumentException("cpu_core_count_invalid");
        }

        int coreCount = cores.length();
        Map<String,String> fields = new LinkedHashMap<>();
        fields.put("cpu_count", String.valueOf(coreCount));
        fields.put("cpu_implementer", implementer);
        long[] minimums = new long[coreCount];
        long[] maximums = new long[coreCount];
        String[] parts = new String[coreCount];
        String[] models = new String[coreCount];
        for (int index = 0; index < coreCount; index++) {
            JSONObject core = cores.optJSONObject(index);
            if (core == null) throw new IllegalArgumentException("cpu_core_invalid:" + index);
            long processor = requiredLong(core, "processor", 0, coreCount - 1);
            if (processor != index) {
                throw new IllegalArgumentException("cpu_processor_order_invalid:" + index);
            }
            String part = requiredString(core, "part");
            String model = requiredString(core, "model");
            if (!part.matches("0x[0-9A-Fa-f]{1,8}") || model.length() > 64) {
                throw new IllegalArgumentException("cpu_core_identity_invalid:" + index);
            }
            long minimum = requiredLong(core, "minimumFrequencyKhz", 1, 10000000);
            long maximum = requiredLong(core, "maximumFrequencyKhz", minimum, 10000000);
            minimums[index] = minimum;
            maximums[index] = maximum;
            parts[index] = part;
            models[index] = model;
            String prefix = "cpu_" + index + "_";
            fields.put(prefix + "processor", String.valueOf(processor));
            fields.put(prefix + "part", part);
            fields.put(prefix + "model", model);
            fields.put(prefix + "minimumFrequencyKhz", String.valueOf(minimum));
            fields.put(prefix + "maximumFrequencyKhz", String.valueOf(maximum));
            if (core.has("variant") && !core.isNull("variant")) {
                fields.put(prefix + "variant", String.valueOf(requiredLong(core, "variant", 0, 15)));
            }
            if (core.has("revision") && !core.isNull("revision")) {
                fields.put(prefix + "revision", String.valueOf(requiredLong(core, "revision", 0, 15)));
            }
            if (core.has("capacity") && !core.isNull("capacity")) {
                fields.put(prefix + "capacity", String.valueOf(requiredLong(core, "capacity", 1, 1024)));
            }
        }
        if (cpu.has("allowedFeatures") && !cpu.isNull("allowedFeatures")) {
            fields.put("cpu_allowed_features", requiredString(cpu, "allowedFeatures"));
        }
        JSONObject gpu = profile.optJSONObject("gpu");
        if (gpu != null) {
            for (String gkey : new String[]{
                "vendor", "renderer", "glVersion", "glVersion31", "glslVersion", "glslVersion31",
                "vkDriverName", "vkDriverInfo", "vkVendorId", "vkDeviceId", "vkDriverId",
                "vkDriverVersionMajor", "vkDriverVersionMinor"
            }) {
                if (gpu.has(gkey) && !gpu.isNull(gkey)) {
                    fields.put("gpu_" + gkey, requiredString(gpu, gkey));
                }
            }
        }
        JSONArray sensors = profile.optJSONArray("sensors");
        if (sensors != null && sensors.length() > 0 && sensors.length() <= 32) {
            StringBuilder tsv = new StringBuilder();
            for (int i = 0; i < sensors.length(); i++) {
                JSONObject s = sensors.optJSONObject(i);
                if (s == null) continue;
                int handle = s.optInt("handle", 0);
                int type = s.optInt("type", 0);
                String typeStr = s.optString("typeString", "").replace('\t', ' ').replace('\n', ' ');
                String name = s.optString("name", "").replace('\t', ' ').replace('\n', ' ');
                String vendor = s.optString("vendor", "").replace('\t', ' ').replace('\n', ' ');
                if (handle <= 0 || type <= 0 || typeStr.isEmpty() || name.isEmpty() || vendor.isEmpty()) continue;
                if (tsv.length() > 0) tsv.append('\n');
                tsv.append(handle).append('\t')
                   .append(type).append('\t')
                   .append(typeStr).append('\t')
                   .append(name).append('\t')
                   .append(vendor).append('\t')
                   .append(s.optInt("version", 1)).append('\t')
                   .append(s.optDouble("maximumRange", 1.0)).append('\t')
                   .append(s.optDouble("resolution", 1.0)).append('\t')
                   .append(s.optDouble("powerMa", 0.0)).append('\t')
                   .append(s.optInt("minimumDelayUs", 0)).append('\t')
                   .append(s.optInt("maximumDelayUs", 0)).append('\t')
                   .append(s.optInt("flags", 0));
            }
            if (tsv.length() > 0) {
                fields.put("sensors_catalog.tsv", tsv.toString());
            }
        }
        JSONArray cameras = profile.optJSONArray("cameras");
        if (cameras != null && cameras.length() > 0 && cameras.length() <= 4) {
            StringBuilder ctsv = new StringBuilder();
            for (int i = 0; i < cameras.length(); i++) {
                JSONObject c = cameras.optJSONObject(i);
                if (c == null) continue;
                String cid = c.optString("id", "");
                JSONObject px = c.optJSONObject("sensorPixelArray");
                JSONObject mm = c.optJSONObject("sensorPhysicalSizeMm");
                if ((!"0".equals(cid) && !"1".equals(cid)) || px == null || mm == null) continue;
                if (ctsv.length() > 0) ctsv.append('\n');
                ctsv.append(cid).append('\t')
                    .append(px.optInt("width", 0)).append('\t')
                    .append(px.optInt("height", 0)).append('\t')
                    .append(mm.optDouble("width", 0.0)).append('\t')
                    .append(mm.optDouble("height", 0.0)).append('\t')
                    .append(c.optDouble("focalLengthMm", 0.0)).append('\t')
                    .append(c.optDouble("aperture", 0.0)).append('\t')
                    .append(c.optBoolean("flashAvailable", false) ? "1" : "0");
            }
            if (ctsv.length() > 0) {
                fields.put("camera_profiles.tsv", ctsv.toString());
            }
        }
        int clusterCount = 1;
        for (int index = 1; index < coreCount; index++) {
            boolean sameAsPrev = minimums[index] == minimums[index - 1]
                    && maximums[index] == maximums[index - 1]
                    && parts[index].equals(parts[index - 1])
                    && models[index].equals(models[index - 1]);
            if (!sameAsPrev) {
                if (maximums[index] < maximums[index - 1] || ++clusterCount > 4) {
                    throw new IllegalArgumentException("cpu_cluster_inconsistent:" + index);
                }
            }
        }

        JSONObject memory = profile.optJSONObject("memory");
        if (memory == null) throw new IllegalArgumentException("memory_profile_required");
        long totalBytes = requiredLong(memory, "totalBytes", 4096, 1L << 50);
        long totalKiB = requiredLong(memory, "totalKiB", 4, 1L << 40);
        long swapBytes = requiredLong(memory, "swapBytes", 0, 1L << 50);
        if (totalKiB > Long.MAX_VALUE / 1024 || totalBytes != totalKiB * 1024
                || totalKiB % 4 != 0 || swapBytes % 1024 != 0) {
            throw new IllegalArgumentException("memory_profile_inconsistent");
        }
        fields.put("memory_totalBytes", String.valueOf(totalBytes));
        fields.put("memory_totalKiB", String.valueOf(totalKiB));
        fields.put("memory_swapBytes", String.valueOf(swapBytes));

        JSONObject storage = profile.optJSONObject("storage");
        if (storage == null) throw new IllegalArgumentException("storage_profile_required");
        long capacityBytes = requiredLong(storage, "capacityBytes", 512, 1L << 50);
        long sectorSizeBytes = requiredLong(storage, "sectorSizeBytes", 1, 1L << 20);
        long sectorCount = requiredLong(storage, "sectorCount", 1, 1L << 50);
        String variant = requiredString(storage, "variant");
        String blockDevice = requiredString(storage, "blockDevice");
        String mountSource = requiredString(storage, "mountSource");
        String technology = requiredString(storage, "technology");
        String filesystem = requiredString(storage, "filesystem");
        boolean capacityMatchesVariant =
                ("128GB".equals(variant) && capacityBytes == 128_000_000_000L)
                || ("256GB".equals(variant) && capacityBytes == 256_000_000_000L)
                || ("512GB".equals(variant) && capacityBytes == 512_000_000_000L);
        boolean mountSourceValid =
                mountSource.startsWith("/dev/block/platform/")
                && mountSource.endsWith("/by-name/userdata")
                && !mountSource.contains("..");
        if (sectorCount > Long.MAX_VALUE / sectorSizeBytes
                || capacityBytes != sectorSizeBytes * sectorCount
                || !capacityMatchesVariant
                || sectorSizeBytes != 512
                || !"sda".equals(blockDevice)
                || !mountSourceValid
                || (!"UFS 2.2".equals(technology) && !"UFS 3.1".equals(technology) && !"UFS 4.0".equals(technology))
                || !"f2fs".equals(filesystem)
                || !requiredBoolean(storage, "sparse")
                || requiredBoolean(storage, "removable")) {
            throw new IllegalArgumentException("storage_profile_inconsistent");
        }
        fields.put("storage_capacityBytes", String.valueOf(capacityBytes));
        fields.put("storage_blockDevice", blockDevice);
        fields.put("storage_mountSource", mountSource);
        fields.put("storage_sectorSizeBytes", String.valueOf(sectorSizeBytes));
        fields.put("storage_sectorCount", String.valueOf(sectorCount));
        fields.put("storage_technology", technology);
        fields.put("storage_filesystem", filesystem);

        return fields;
    }

    private static Map<String,Object> stageProfileFiles(
            Map<String,String> fields, Ops ops) throws Exception {
        List<Object> writes = new ArrayList<>();
        String base = "set -eu;d=/data/local/tmp/xenoid-profile;mkdir -p \"$d\";";
        StringBuilder command = new StringBuilder(base);
        for (Map.Entry<String,String> entry : fields.entrySet()) {
            String name = entry.getKey();
            if (!name.matches("[A-Za-z0-9._-]+")) {
                throw new IllegalArgumentException("profile_stage_key_invalid:" + name);
            }
            String fragment = "printf %s " + RootHelper.shellQuote(entry.getValue() + "\n")
                    + " > \"$d/." + name + ".tmp\" && mv -f \"$d/." + name + ".tmp\" \"$d/"
                    + name + "\";";
            if (command.length() + fragment.length() > 700) {
                Map<String,Object> write = ops.exec(command.toString());
                writes.add(write);
                if (write == null || !Boolean.TRUE.equals(write.get("ok"))) {
                    throw new IllegalStateException("profile_files_stage_failed");
                }
                command.setLength(0);
                command.append(base);
            }
            command.append(fragment);
        }
        if (command.length() > base.length()) {
            Map<String,Object> write = ops.exec(command.toString());
            writes.add(write);
            if (write == null || !Boolean.TRUE.equals(write.get("ok"))) {
                throw new IllegalStateException("profile_files_stage_failed");
            }
        }
        Map<String,Object> action = new LinkedHashMap<>();
        action.put("ok", true);
        action.put("operation", "stageProfileFiles");
        action.put("fieldCount", fields.size());
        action.put("writes", writes);
        return action;
    }

    private static Map<String,Object> stageEffectiveProfile(Context context, JSONObject profile) throws Exception {
        Map<String,Object> action = new LinkedHashMap<>();
        byte[] encoded = profile.toString().getBytes(StandardCharsets.UTF_8);
        if (encoded.length == 0 || encoded.length > 256 * 1024) {
            throw new IllegalArgumentException("effective_profile_size_invalid");
        }
        File directory = context.getNoBackupFilesDir();
        File prepared = new File(directory, ".device-profile.stage.tmp");
        File staged = new File(directory, "device-profile.stage");
        if (prepared.exists() && !prepared.delete()) {
            throw new IllegalStateException("effective_profile_prepare_failed");
        }
        try {
            try (FileOutputStream output = new FileOutputStream(prepared, false)) {
                output.write(encoded);
                output.flush();
                output.getFD().sync();
            }
            Os.chmod(prepared.getAbsolutePath(), 0600);
            try {
                Files.move(prepared.toPath(), staged.toPath(),
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException failure) {
                throw new IllegalStateException("effective_profile_atomic_move_unsupported", failure);
            }
            String digest = sha256(encoded);
            boolean published = RootHelper.publishDeviceProfile(staged, encoded.length, digest);
            action.put("ok", published);
            action.put("operation", "stageEffectiveProfile");
            action.put("size", encoded.length);
            action.put("sha256", digest);
            if (!published) {
                throw new IllegalStateException("effective_profile_publish_failed");
            }
            return action;
        } finally {
            Arrays.fill(encoded, (byte) 0);
            if (prepared.exists()) prepared.delete();
            if (staged.exists()) staged.delete();
        }
    }

    private static String sha256(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder out = new StringBuilder(digest.length * 2);
        for (byte value : digest) out.append(String.format(Locale.ROOT, "%02x", value));
        return out.toString();
    }

    private static String requiredString(JSONObject object, String key) {
        Object raw = object.opt(key);
        if (raw == null || raw == JSONObject.NULL) {
            throw new IllegalArgumentException("profile_field_required:" + key);
        }
        if (raw instanceof JSONObject || raw instanceof JSONArray) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        String value = String.valueOf(raw);
        if (value.length() == 0) {
            throw new IllegalArgumentException("profile_field_required:" + key);
        }
        if (value.indexOf('\0') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        return value;
    }

    private static String requiredNullableEmptyString(JSONObject object, String key) {
        if (!object.has(key) || object.isNull(key)) {
            throw new IllegalArgumentException("profile_field_required:" + key);
        }
        Object raw = object.opt(key);
        if (raw == null || raw == JSONObject.NULL || raw instanceof JSONObject || raw instanceof JSONArray) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        String value = String.valueOf(raw);
        if (value.indexOf('\0') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        return value;
    }

    private static void validateDisplayExtras(JSONObject display) {
        if (display.has("supportedRefreshRatesHz") && !display.isNull("supportedRefreshRatesHz")) {
            JSONArray rates = display.optJSONArray("supportedRefreshRatesHz");
            if (rates == null || rates.length() == 0) {
                throw new IllegalArgumentException("display_profile_invalid");
            }
            for (int i = 0; i < rates.length(); i++) {
                Object item = rates.opt(i);
                if (!(item instanceof Number)) {
                    throw new IllegalArgumentException("display_profile_invalid");
                }
                double rate = ((Number) item).doubleValue();
                if (!Double.isFinite(rate) || rate < 1.0 || rate > 1000.0) {
                    throw new IllegalArgumentException("display_profile_invalid");
                }
            }
        }
        if (display.has("modes") && !display.isNull("modes")) {
            JSONArray modes = display.optJSONArray("modes");
            if (modes == null || modes.length() == 0) {
                throw new IllegalArgumentException("display_profile_invalid");
            }
            for (int i = 0; i < modes.length(); i++) {
                JSONObject mode = modes.optJSONObject(i);
                if (mode == null) {
                    throw new IllegalArgumentException("display_profile_invalid");
                }
                requiredLong(mode, "id", 1, 10000);
                requiredLong(mode, "width", 64, 16384);
                requiredLong(mode, "height", 64, 16384);
                Object rr = mode.opt("refreshRateHz");
                if (!(rr instanceof Number)) {
                    throw new IllegalArgumentException("display_profile_invalid");
                }
                double rate = ((Number) rr).doubleValue();
                if (!Double.isFinite(rate) || rate < 1.0 || rate > 1000.0) {
                    throw new IllegalArgumentException("display_profile_invalid");
                }
            }
        }
    }

    private static void validateSuppliedIds(JSONObject ids) {
        if (ids.has("serial") && !ids.isNull("serial")) {
            String candidateSerial = requiredNullableEmptyString(ids, "serial").trim();
            if (candidateSerial.length() > 0 && !"REGENERATE".equals(candidateSerial)
                    && !candidateSerial.matches("[A-Za-z0-9][A-Za-z0-9._-]{5,31}")) {
                throw new IllegalArgumentException("serial_invalid");
            }
        }
        if (ids.has("android_id") && !ids.isNull("android_id")) {
            String value = requiredNullableEmptyString(ids, "android_id").trim();
            if (value.length() > 0 && !"REGENERATE".equals(value)
                    && !value.matches("[0-9a-fA-F]{16}")) {
                throw new IllegalArgumentException("android_id_invalid");
            }
        }
        if (ids.has("boot_id") && !ids.isNull("boot_id")) {
            String value = requiredNullableEmptyString(ids, "boot_id").trim();
            if (value.length() > 0 && !"REGENERATE".equals(value)
                    && !value.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")) {
                throw new IllegalArgumentException("boot_id_invalid");
            }
        }
        if (ids.has("imei") && !ids.isNull("imei")) {
            String value = requiredNullableEmptyString(ids, "imei").trim();
            if (value.length() > 0 && !"REGENERATE".equals(value)
                    && !value.matches("[0-9]{15}")) {
                throw new IllegalArgumentException("imei_invalid");
            }
        }
        if (ids.has("imeisv") && !ids.isNull("imeisv")) {
            String value = requiredNullableEmptyString(ids, "imeisv").trim();
            if (value.length() > 0 && !"REGENERATE".equals(value)
                    && !value.matches("[0-9]{2}")) {
                throw new IllegalArgumentException("imeisv_invalid");
            }
        }
    }

    private static boolean requiredBoolean(JSONObject object, String key) {
        Object raw = object.opt(key);
        if (!(raw instanceof Boolean)) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        return (Boolean) raw;
    }

    private static long requiredLong(JSONObject object, String key, long minimum, long maximum) {
        Object raw = object.opt(key);
        if (raw == null || raw == JSONObject.NULL) {
            throw new IllegalArgumentException("profile_field_required:" + key);
        }
        if (raw instanceof Boolean || raw instanceof JSONObject || raw instanceof JSONArray) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        String text = String.valueOf(raw);
        if (!text.matches("-?(?:0|[1-9][0-9]*)")) {
            throw new IllegalArgumentException("profile_field_invalid:" + key);
        }
        try {
            long value = Long.parseLong(text);
            if (value < minimum || value > maximum) {
                throw new IllegalArgumentException("profile_field_out_of_range:" + key);
            }
            return value;
        } catch (NumberFormatException failure) {
            throw new IllegalArgumentException("profile_field_invalid:" + key, failure);
        }
    }

    private static void validateBatteryProfile(JSONObject battery) {
        if (battery == null) {
            throw new IllegalArgumentException("battery_profile_required");
        }
        long level = requiredLong(battery, "level", 0, 100);
        long scale = requiredLong(battery, "scale", 100, 100);
        requiredLong(battery, "voltage", 1000, 6000);
        requiredLong(battery, "temperature", -500, 1000);
        long status = requiredLong(battery, "status", 1, 5);
        long plugged = requiredLong(battery, "plugged", 0, 4);
        if (plugged == 3 || (plugged == 0 && status == 2)
                || (plugged != 0 && status == 3)
                || (status == 5 && level != scale)) {
            throw new IllegalArgumentException("battery_state_inconsistent");
        }
        requiredLong(battery, "health", 1, 7);
        requiredLong(battery, "present", 0, 1);
        if (!"Li-ion".equals(requiredString(battery, "technology"))) {
            throw new IllegalArgumentException("battery_technology_invalid");
        }
        long capacityMah = requiredLong(battery, "capacityMah", 1, 100000);
        long minimumCapacityMah =
                requiredLong(battery, "minimumCapacityMah", 1, capacityMah);
        long designUah =
                requiredLong(battery, "chargeFullDesignUah", 1, 100000000);
        long fullUah = requiredLong(battery, "chargeFullUah", 1, designUah);
        long counterUah =
                requiredLong(battery, "chargeCounterUah", 0, fullUah);
        if (minimumCapacityMah > capacityMah
                || designUah != capacityMah * 1000
                || counterUah != fullUah * level / scale) {
            throw new IllegalArgumentException("battery_capacity_inconsistent");
        }
    }

    private static String batteryKernelParameter(String key) {
        if ("level".equals(key)) return "battery_level";
        if ("voltage".equals(key)) return "battery_voltage_mv";
        if ("temperature".equals(key)) return "battery_temperature_deci_c";
        if ("status".equals(key)) return "battery_status_android";
        if ("plugged".equals(key)) return "battery_plugged_android";
        if ("health".equals(key)) return "battery_health_android";
        if ("present".equals(key)) return "battery_present";
        if ("chargeFullDesignUah".equals(key)) {
            return "battery_charge_full_design_uah";
        }
        if ("chargeFullUah".equals(key)) return "battery_charge_full_uah";
        if ("chargeCounterUah".equals(key)) return "battery_charge_counter_uah";
        return null;
    }

    private static Map<String,Object> applyDisplayMetrics(
            String width, String height, String densityDpi) {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("field", "display.metrics");
        out.put("value", width + "x" + height + "@" + densityDpi);
        List<Object> actions = new ArrayList<>();
        actions.add(RootHelper.exec(
                "mkdir -p /data/local/tmp/xenoid-profile && "
                + "printf %s " + RootHelper.shellQuote(width + "\n")
                + " > /data/local/tmp/xenoid-profile/display_width && "
                + "printf %s " + RootHelper.shellQuote(height + "\n")
                + " > /data/local/tmp/xenoid-profile/display_height && "
                + "printf %s " + RootHelper.shellQuote(densityDpi + "\n")
                + " > /data/local/tmp/xenoid-profile/display_density_dpi && "
                + displayWmCommand(width, height, densityDpi)));
        out.put("actions", actions);
        boolean ok = true;
        for (Object action : actions) {
            if (action instanceof Map && !Boolean.TRUE.equals(((Map<?,?>) action).get("ok"))) {
                ok = false;
            }
        }
        out.put("ok", ok);
        out.put("applied", ok);
        return out;
    }



    /**
     * Re-applies the display metrics from this instance's effective profile on
     * every service start. The wm size/density override is runtime state that
     * does not survive a container restart, while the host only re-runs
     * identity convergence when the persisted identity actually drifts. Reading
     * the instance's own staged effective profile keeps this per-instance and
     * free of any hardcoded resolution.
     */
    static Map<String,Object> reapplyDisplayFromEffectiveProfile() {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("field", "display.metrics");
        out.put("operation", "reapplyDisplayFromEffectiveProfile");
        Map<String,Object> read = RootHelper.exec(
                "cat /data/local/tmp/xenoid-profile/effective.json 2>/dev/null || true");
        // A failed exec means the root helper is not reachable yet; that is
        // retryable and must NOT be mistaken for "no profile staged".
        if (read == null || !Boolean.TRUE.equals(read.get("ok"))) {
            out.put("ok", false);
            out.put("retryable", "rootd_unavailable");
            return out;
        }
        String text = String.valueOf(read.get("stdout"));
        JSONObject display = null;
        if (text != null && !text.trim().isEmpty()) {
            try {
                display = new JSONObject(text).optJSONObject("display");
            } catch (Exception ignored) {
                display = null;
            }
        }
        if (display == null) {
            // Nothing staged yet: the host applies identity on the normal path
            // for a fresh instance; there is no per-instance value to replay.
            out.put("ok", true);
            android.util.Log.i("XenoidDisplay", "reapply skipped: no display profile in effective.json");
            out.put("skipped", "display_profile_absent");
            return out;
        }
        try {
            String width = String.valueOf(requiredLong(display, "width", MIN_DISPLAY_WIDTH, MAX_DISPLAY_WIDTH));
            String height = String.valueOf(requiredLong(display, "height", MIN_DISPLAY_HEIGHT, MAX_DISPLAY_HEIGHT));
            String densityDpi = String.valueOf(requiredLong(display, "densityDpi", 72, 2000));
            Map<String,Object> applied = applyDisplayMetrics(width, height, densityDpi);
            out.put("ok", applied.get("ok"));
            out.put("applied", applied.get("ok"));
            android.util.Log.i("XenoidDisplay", "reapply applied " + width + "x" + height + "@" + densityDpi + " ok=" + applied.get("ok"));
            out.put("value", width + "x" + height + "@" + densityDpi);
            return out;
        } catch (Exception failure) {
            android.util.Log.w("XenoidDisplay", "reapply error: " + failure);
            out.put("ok", false);
            out.put("applied", false);
            out.put("error", "display_profile_invalid");
            return out;
        }
    }
    static Map<String,Object> reapplyRuntimeIdentityFromStagedProfile() {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("field", "net.hostname");
        out.put("operation", "reapplyRuntimeIdentityFromStagedProfile");
        Map<String,Object> read = RootHelper.exec(
                "cat /data/local/tmp/xenoid-profile/hostname 2>/dev/null || true");
        if (read == null || !Boolean.TRUE.equals(read.get("ok"))) {
            out.put("ok", false);
            out.put("retryable", "rootd_unavailable");
            return out;
        }
        String hostname = String.valueOf(read.get("stdout")).trim();
        if (hostname.isEmpty()) {
            out.put("ok", true);
            out.put("skipped", "hostname_absent");
            return out;
        }
        if (!hostname.matches("[A-Za-z0-9][A-Za-z0-9-]{0,62}")) {
            out.put("ok", false);
            out.put("error", "hostname_invalid");
            return out;
        }
        return applyField("net.hostname", hostname);
    }


    static Map<String,Object> setField(String field, String value) {
        Map<String,Object> out = applyField(field, value);
        boolean inputField = field != null
                && (field.startsWith("input.")
                    || field.startsWith("touch.")
                    || "display.width".equals(field)
                    || "display.height".equals(field));
        if (inputField && Boolean.TRUE.equals(out.get("ok"))) {
            Map<String,Object> reload = RootHelper.inputReload();
            out.put("inputReload", reload);
            if (!Boolean.TRUE.equals(reload.get("ok"))) {
                out.put("ok", false);
                out.put("error", "input_driver_reload_failed");
            }
        }
        return out;
    }

    private static Map<String,Object> applyField(String field, String value) {
        return applyField(field, value, true);
    }

    private static Map<String,Object> applyField(String field, String value, boolean refreshBattery) {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("field", field);
        out.put("value", value);
        List<Object> actions = new ArrayList<>();
        if ("android_id".equals(field) || "settings.secure.android_id".equals(field)) {
            // SettingsProvider is the sole owner of the device-wide secure
            // android_id. Put it and read it back (with a bounded retry) instead
            // of hand-editing settings_secure.xml: that store is Android 12+
            // binary XML (ABX), so an offline text rewrite silently replaced the
            // whole file. A read-back mismatch fails the field apply.
            actions.add(RootHelper.exec(
                    "v=" + RootHelper.shellQuote(value) + "; i=0; "
                    + "while [ $i -lt 3 ]; do settings put secure android_id \"$v\"; "
                    + "cur=$(settings get secure android_id 2>/dev/null); "
                    + "[ \"$cur\" = \"$v\" ] && exit 0; i=$((i+1)); sleep 1; done; "
                    + "echo android_id_readback_mismatch >&2; exit 1"));
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/android_id"));
        } else if ("device_name".equals(field)) {
            actions.add(RootHelper.exec("settings put global device_name " + RootHelper.shellQuote(value)));
        } else if ("net.hostname".equals(field) || "hostname".equals(field)) {
            String hostname = value.trim();
            if (!hostname.matches("[A-Za-z0-9][A-Za-z0-9-]{0,62}")) {
                throw new IllegalArgumentException("hostname_invalid");
            }
            out.put("value", hostname);
            actions.add(RootHelper.exec(
                    "set -eu; d=/data/local/tmp/xenoid-profile; mkdir -p \"$d\"; "
                    + "umask 077; printf %s " + RootHelper.shellQuote(hostname + "\n")
                    + " > \"$d/hostname.new\"; chmod 600 \"$d/hostname.new\"; "
                    + "mv -f \"$d/hostname.new\" \"$d/hostname\"; "
                    + "setprop net.hostname " + RootHelper.shellQuote(hostname)));
        } else if ("bluetooth_address".equals(field)) {
            String address = value.trim().toUpperCase(Locale.ROOT);
            if (!address.matches("[0-9A-F]{2}(:[0-9A-F]{2}){5}")) {
                throw new IllegalArgumentException("bluetooth_address_invalid");
            }
            out.put("value", address);
            actions.add(RootHelper.exec(
                    "settings --user 0 put secure bluetooth_address "
                    + RootHelper.shellQuote(address)
                    + " && settings --user 0 put secure bluetooth_addr_valid 1"
                    + " && settings --user 0 put global bluetooth_on 0"
                    + " && settings --user 0 put global ble_scan_always_enabled 0"));
        } else if ("boot_id".equals(field)) {
            actions.add(RootHelper.exec("setprop persist.xenoid.boot_id " + RootHelper.shellQuote(value)));
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/boot_id"));
            actions.add(RootHelper.exec("test -x /system/bin/xenoid-overlay-helper && /system/bin/xenoid-overlay-helper apply >/data/local/tmp/xenoid-overlay.log 2>&1 || true"));
        } else if ("imei".equals(field) || "persist.xenoid.radio.imei".equals(field)) {
            actions.add(RootHelper.exec("setprop persist.xenoid.radio.imei " + RootHelper.shellQuote(value)));
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/imei"));
        } else if ("imeisv".equals(field) || "persist.xenoid.radio.imeisv".equals(field)) {
            actions.add(RootHelper.exec("setprop persist.xenoid.radio.imeisv " + RootHelper.shellQuote(value)));
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/imeisv"));
        } else if ("serial".equals(field) || "ro.serialno".equals(field) || "ro.boot.serialno".equals(field)) {
            String serial = value.trim();
            if (!serial.matches("[A-Za-z0-9][A-Za-z0-9._-]{5,31}")) {
                throw new IllegalArgumentException("serial_invalid");
            }
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(serial + "\n") + " > /data/local/tmp/xenoid-profile/.serial.tmp && mv -f /data/local/tmp/xenoid-profile/.serial.tmp /data/local/tmp/xenoid-profile/serial"));
            actions.add(RootHelper.exec("set -eu; [ -n \"$(getprop ro.serialno)\" ] || setprop ro.serialno " + RootHelper.shellQuote(serial) + "; [ -n \"$(getprop ro.boot.serialno)\" ] || setprop ro.boot.serialno " + RootHelper.shellQuote(serial) + "; test -x /system/bin/xenoid-prop-area && /system/bin/xenoid-prop-area --identity >/data/local/tmp/xenoid-prop-area.log 2>&1 || true"));
            actions.add(RootHelper.exec("test -x /system/bin/xenoid-overlay-helper && /system/bin/xenoid-overlay-helper apply >/data/local/tmp/xenoid-overlay.log 2>&1 || true"));
        } else if (field.startsWith("persist.")) {
            actions.add(RootHelper.exec("setprop " + RootHelper.shellQuote(field) + " " + RootHelper.shellQuote(value)));
        } else if (field.startsWith("ro.")) {
            actions.add(RootHelper.exec("test -x /system/bin/xenoid-prop-area && /system/bin/xenoid-prop-area --identity >/data/local/tmp/xenoid-prop-area.log 2>&1"));
        } else if (field.startsWith("usb.")) {
            String key = field.substring("usb.".length()).replace('-', '_');
            String outName = "usb_" + key;
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/" + outName));
            actions.add(RootHelper.exec("test -x /system/bin/xenoid-overlay-helper && /system/bin/xenoid-overlay-helper apply >/data/local/tmp/xenoid-overlay.log 2>&1 || true"));
        } else if (field.startsWith("network.") || "mac".equals(field)
                || "mac_address".equals(field) || "wifi_mac".equals(field)
                || "ip".equals(field) || "ip_address".equals(field)
                || "mtu".equals(field) || "ifname".equals(field)) {
            out.put("actions", actions);
            out.put("ok", false);
            out.put("applied", false);
            out.put("error", "network_identity_location_owned");
            return out;
        } else if (field.startsWith("battery.")) {
            actions.add(RootHelper.exec("setprop "
                    + RootHelper.shellQuote("persist.xenoid." + field.replace(".", "_"))
                    + " " + RootHelper.shellQuote(value)));
            actions.add(RootHelper.exec(
                    "mkdir -p /data/local/tmp/xenoid-profile && printf %s "
                    + RootHelper.shellQuote(value + "\n") + " > "
                    + RootHelper.shellQuote(
                            "/data/local/tmp/xenoid-profile/"
                            + field.replace("/", "_").replace(".", "_"))));
            String key = field.substring("battery.".length());
            String parameter = batteryKernelParameter(key);
            if (parameter != null) {
                String path = "/sys/module/xenoid_kmod/parameters/" + parameter;
                actions.add(RootHelper.exec(
                        "test ! -e " + RootHelper.shellQuote(path)
                        + " || printf %s " + RootHelper.shellQuote(value + "\n")
                        + " > " + RootHelper.shellQuote(path)));
            }
            if (refreshBattery) {
                actions.add(RootHelper.exec(
                        "test -x /system/bin/xenoid-overlay-helper"
                        + " && /system/bin/xenoid-overlay-helper apply"
                        + " >/data/local/tmp/xenoid-overlay.log 2>&1"));
                actions.add(RootHelper.exec(BATTERY_HEALTH_REFRESH));
            }
        } else if (field.startsWith("thermal.")) {
            String rest = field.substring("thermal.".length()).replace("zone", "").replace("thermal_zone", "");
            String[] parts = rest.split("\\.");
            String zone = parts.length > 0 ? parts[0].replaceAll("[^0-9]", "") : "0";
            String key = parts.length > 1 ? parts[1] : "temp";
            if (zone.length() == 0) zone = "0";
            String outName = "type".equals(key) ? "thermal_zone" + zone + "_type" : "thermal_zone" + zone + "_temp";
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/" + outName));
            actions.add(RootHelper.exec("test -x /system/bin/xenoid-overlay-helper && /system/bin/xenoid-overlay-helper apply >/data/local/tmp/xenoid-overlay.log 2>&1 || true"));
        } else if (field.startsWith("display.")) {
            String key = field.substring("display.".length()).replace('-', '_');
            String outName = "densityDpi".equals(key) || "density_dpi".equals(key)
                    ? "display_density_dpi" : "display_" + key;
            actions.add(RootHelper.exec(
                    "mkdir -p /data/local/tmp/xenoid-profile && printf %s "
                    + RootHelper.shellQuote(value + "\n") + " > "
                    + RootHelper.shellQuote("/data/local/tmp/xenoid-profile/" + outName)));
            actions.add(RootHelper.exec(
                    "test -x /system/bin/xenoid-overlay-helper && "
                    + "/system/bin/xenoid-overlay-helper apply "
                    + ">/data/local/tmp/xenoid-overlay.log 2>&1 || true"));
        } else if (field.startsWith("input.") || field.startsWith("touch.")) {
            String key = field.substring(field.indexOf('.') + 1).replace('-', '_');
            String outName = ("name".equals(key) || "device_name".equals(key)) ? "input_name" : "input_" + key;
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile && printf %s " + RootHelper.shellQuote(value + "\n") + " > /data/local/tmp/xenoid-profile/" + outName));
            actions.add(RootHelper.exec("test -x /system/bin/xenoid-overlay-helper && /system/bin/xenoid-overlay-helper apply >/data/local/tmp/xenoid-overlay.log 2>&1 || true"));
        } else if ("locale".equals(field) || "timezone".equals(field)) {
            out.put("ok", false);
            out.put("applied", false);
            out.put("error", "location_identity_owned");
            return out;
        } else {
            actions.add(RootHelper.exec("mkdir -p /data/local/tmp/xenoid-profile/fields && printf %s " + RootHelper.shellQuote(value) + " > /data/local/tmp/xenoid-profile/fields/" + RootHelper.shellQuote(field.replace('/', '_'))));
        }
        out.put("actions", actions);
        boolean ok = true;
        for (Object action : actions) {
            if (action instanceof Map
                    && !Boolean.TRUE.equals(((Map<?,?>) action).get("ok"))) {
                ok = false;
            }
        }
        out.put("ok", ok);
        out.put("applied", ok);
        if (!ok) out.put("error", "profile_field_apply_failed");
        return out;
    }

    private static Map<String,String> generatedUnique(String tac) {
        Map<String,String> g = new LinkedHashMap<>();
        g.put("android_id", hex(8));
        g.put("boot_id", UUID.randomUUID().toString());
        g.put("serial", randomSerial());
        g.put("imei", randomImei(tac));
        g.put("imeisv", "01");
        return g;
    }
    private static String randomSerial() { return hex(8).toUpperCase(Locale.ROOT); }
    private static String randomImei(String tac) {
        String effectiveTac = (tac != null && tac.matches("[0-9]{8}")) ? tac : IMEI_TAC;
        // TAC is a same-model constant; only the 6-digit serial section rotates,
        // followed by the Luhn check digit.
        StringBuilder first = new StringBuilder(effectiveTac);
        while (first.length() < 14) first.append(RNG.nextInt(10));
        int total = 0;
        for (int i = 0; i < first.length(); i++) {
            int digit = first.charAt(i) - '0';
            if ((i & 1) == 1) {
                digit *= 2;
                digit = digit / 10 + digit % 10;
            }
            total += digit;
        }
        return first.toString() + ((10 - total % 10) % 10);
    }
    private static String hex(int bytes) { byte[] b = new byte[bytes]; RNG.nextBytes(b); StringBuilder s = new StringBuilder(); for(byte x:b) s.append(String.format("%02x", x)); return s.toString(); }
}
