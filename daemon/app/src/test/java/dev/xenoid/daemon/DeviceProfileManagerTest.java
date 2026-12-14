package dev.xenoid.daemon;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.json.JSONObject;
import org.junit.Test;

public class DeviceProfileManagerTest {
    private static JSONObject loadCanonicalRavenProfile() throws Exception {
        Path path = Paths.get("../../examples/fingerprints/pixel-raven-android13.json")
                .toAbsolutePath().normalize();
        if (!Files.exists(path)) {
            path = Paths.get("../examples/fingerprints/pixel-raven-android13.json")
                    .toAbsolutePath().normalize();
        }
        String text = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        return new JSONObject(text);
    }

    // A real-shaped Health reply for a dynamic sample, not the profile's seeds.
    private static final String KERNEL_SAMPLE = "POWER_SUPPLY_NAME=battery\n"
            + "POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_HEALTH=Good\n"
            + "POWER_SUPPLY_PRESENT=1\nPOWER_SUPPLY_TECHNOLOGY=Li-ion\nPOWER_SUPPLY_CAPACITY=68\n"
            + "POWER_SUPPLY_VOLTAGE_NOW=4092000\nPOWER_SUPPLY_TEMP=315\nPOWER_SUPPLY_CURRENT_NOW=-420000\n"
            + "POWER_SUPPLY_CHARGE_FULL_DESIGN=5003000\nPOWER_SUPPLY_CHARGE_FULL=5003000\n"
            + "POWER_SUPPLY_CHARGE_COUNTER=3402040\nac=0\nusb=0\nwireless=0\n";
    private static final String BATTERY_SERVICE_SAMPLE = "Current Battery Service state:\n"
            + "  AC powered: false\n  USB powered: false\n  Wireless powered: false\n"
            + "  Charge counter: 3402040\n  status: 3\n  health: 2\n  present: true\n"
            + "  level: 68\n  scale: 100\n  voltage: 4092\n  temperature: 315\n  technology: Li-ion\n";

    private static String propertyReply(long value) {
        return String.format(Locale.ROOT,
                "Result: Parcel(\n  0x00000000: 00000000 00000000 00000001 %08x '................'\n"
                + "  0x00000010: %08x                            '....            ')\n",
                (int) value, (int) (value >>> 32));
    }

    private static String healthReadback(String capacityReply, String batteryService, String after) {
        return KERNEL_SAMPLE + "---\n" + capacityReply + "---\n" + propertyReply(3) + "---\n"
                + propertyReply(3402040) + "---\n" + propertyReply(-420000) + "---\n"
                + batteryService + "---\n" + after;
    }

    private static final String HEALTH_READBACK =
            healthReadback(propertyReply(68), BATTERY_SERVICE_SAMPLE, KERNEL_SAMPLE);

    private static final class RecordingOps implements DeviceProfileManager.Ops {
        final List<String> calls = new ArrayList<>();
        final ArrayDeque<String> healthReadbacks = new ArrayDeque<>();
        String failOnSubstring = null;
        String overlayStatusStdout = "{\"ok\":true,\"expectedCount\":10,\"activeCount\":10,\"missingCount\":0,\"duplicateCount\":0,\"targets\":[]}";
        boolean failInputReload = false;
        boolean failStageEffective = false;
        boolean returnStageEffectiveFalse = false;
        JSONObject stagedEffectiveProfile = null;

        @Override public Map<String, Object> exec(String command, int timeoutMs) {
            calls.add("exec:" + command);
            Map<String, Object> res = new LinkedHashMap<>();
            if (failOnSubstring != null && command.contains(failOnSubstring)) {
                res.put("ok", false);
                res.put("exit", 1);
                res.put("stderr", "simulated failure");
                return res;
            }
            res.put("ok", true);
            res.put("exit", 0);
            if (command.contains("status-json")) {
                res.put("stdout", overlayStatusStdout);
            } else if (command.contains("/system/bin/dumpsys -t 1 battery")) {
                res.put("stdout", healthReadbacks.isEmpty() ? HEALTH_READBACK : healthReadbacks.remove());
            } else {
                res.put("stdout", "");
            }
            return res;
        }

        @Override public Map<String, Object> inputReload() {
            calls.add("inputReload");
            Map<String, Object> res = new LinkedHashMap<>();
            res.put("ok", !failInputReload);
            return res;
        }

        @Override public Map<String, Object> stageEffectiveProfile(Context context, JSONObject profile)
                throws Exception {
            calls.add("stageEffectiveProfile");
            if (failStageEffective) {
                throw new IllegalStateException("effective_profile_publish_failed");
            }
            if (returnStageEffectiveFalse) {
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("ok", false);
                res.put("operation", "stageEffectiveProfile");
                return res;
            }
            stagedEffectiveProfile = new JSONObject(profile.toString());
            Map<String, Object> res = new LinkedHashMap<>();
            res.put("ok", true);
            res.put("operation", "stageEffectiveProfile");
            return res;
        }
    }

    @Test public void validateOnlyAcceptsCanonicalRavenWithoutSideEffectsAndForcesRegenerateFalse()
            throws Exception {
        JSONObject req = new JSONObject();
        req.put("profile", loadCanonicalRavenProfile());
        req.put("regenerateUnique", true);
        req.put("validateOnly", true);

        RecordingOps ops = new RecordingOps();
        Map<String, Object> result = DeviceProfileManager.apply(null, req.toString(), true, true, ops);
        assertEquals(Boolean.TRUE, result.get("ok"));
        assertEquals(Boolean.TRUE, result.get("validated"));
        assertEquals(Boolean.FALSE, result.get("regenerateUnique"));
        assertTrue(((List<?>) result.get("actions")).isEmpty());
        assertTrue("validateOnly must perform zero root/bootstrap writes", ops.calls.isEmpty());
    }

    @Test public void validateOnlyRejectsLocationOwnedAndInvalidSectionsBeforeMutation() throws Exception {
        RecordingOps ops = new RecordingOps();
        JSONObject withLocale = loadCanonicalRavenProfile();
        withLocale.put("locale", "en-US");
        Map<String, Object> localeRes = DeviceProfileManager.apply(null, withLocale.toString(), false, false, ops);
        assertEquals(Boolean.FALSE, localeRes.get("ok"));
        assertEquals(Boolean.FALSE, localeRes.get("accepted"));
        assertEquals("profile_field_apply_failed", localeRes.get("error"));
        assertTrue(String.valueOf(localeRes.get("detail")).contains("location_identity_owned"));
        assertTrue(((List<?>) localeRes.get("actions")).isEmpty());
        assertTrue(ops.calls.isEmpty());

        JSONObject withoutInput = loadCanonicalRavenProfile();
        withoutInput.remove("input");
        Map<String, Object> inputRes = DeviceProfileManager.apply(null, withoutInput.toString(), false, false, ops);
        assertEquals(Boolean.FALSE, inputRes.get("ok"));
        assertEquals(Boolean.FALSE, inputRes.get("accepted"));
        assertEquals("profile_field_apply_failed", inputRes.get("error"));
        assertTrue(String.valueOf(inputRes.get("detail")).contains("input_profile_required"));
        assertTrue(((List<?>) inputRes.get("actions")).isEmpty());
        assertTrue(ops.calls.isEmpty());

        JSONObject badSerial = loadCanonicalRavenProfile();
        badSerial.getJSONObject("ids").put("serial", "bad serial!");
        Map<String, Object> serialRes = DeviceProfileManager.apply(null, badSerial.toString(), true, true, ops);
        assertEquals(Boolean.FALSE, serialRes.get("ok"));
        assertEquals(Boolean.FALSE, serialRes.get("accepted"));
        assertEquals(Boolean.FALSE, serialRes.get("validated"));
        assertEquals(Boolean.FALSE, serialRes.get("regenerateUnique"));
        assertEquals("profile_field_apply_failed", serialRes.get("error"));
        assertTrue(String.valueOf(serialRes.get("detail")).contains("serial_invalid"));
        assertTrue(((List<?>) serialRes.get("actions")).isEmpty());
        assertTrue(ops.calls.isEmpty());

        // Invalid nonempty display dimensions/metrics must be rejected in BOTH validateOnly and apply
        Object[][] badDisplayCases = new Object[][]{
            {"width", "not-a-number"},
            {"width", "1440x3120"},
            {"width", "0"},
            {"width", -1080},
            {"width", 319},
            {"width", 2881},
            {"height", "abc"},
            {"height", "0"},
            {"height", -3120},
            {"height", 479},
            {"height", 6241},
            {"densityDpi", "high"},
            {"densityDpi", 0},
            {"densityDpi", 50},
            {"physicalPpi", "512ppi"},
            {"defaultRefreshRateHz", "120hz"},
            {"defaultRefreshRateHz", 75},
            {"peakRefreshRateHz", 60},
        };
        for (Object[] tc : badDisplayCases) {
            String key = (String) tc[0];
            Object badValue = tc[1];
            JSONObject badDisplay = loadCanonicalRavenProfile();
            badDisplay.getJSONObject("display").put(key, badValue);
            RecordingOps validateOps = new RecordingOps();
            Map<String, Object> vRes = DeviceProfileManager.apply(null, badDisplay.toString(), true, true, validateOps);
            assertEquals("validateOnly must reject display." + key + "=" + badValue, Boolean.FALSE, vRes.get("ok"));
            assertEquals(Boolean.FALSE, vRes.get("accepted"));
            assertEquals(Boolean.FALSE, vRes.get("validated"));
            assertEquals(Boolean.FALSE, vRes.get("regenerateUnique"));
            assertEquals("profile_field_apply_failed", vRes.get("error"));
            assertTrue("validateOnly must not execute any ops for display." + key, validateOps.calls.isEmpty());

            RecordingOps applyOps = new RecordingOps();
            Map<String, Object> aRes = DeviceProfileManager.apply(null, badDisplay.toString(), false, false, applyOps);
            assertEquals("apply must reject display." + key + "=" + badValue, Boolean.FALSE, aRes.get("ok"));
            assertEquals(Boolean.FALSE, aRes.get("accepted"));
            assertEquals("profile_field_apply_failed", aRes.get("error"));
            assertTrue("apply must not mutate before validation for display." + key, applyOps.calls.isEmpty());
        }

        JSONObject missingDisplay = loadCanonicalRavenProfile();
        missingDisplay.remove("display");
        RecordingOps missingDisplayOps = new RecordingOps();
        Map<String, Object> missingDisplayRes = DeviceProfileManager.apply(
                null, missingDisplay.toString(), false, true, missingDisplayOps);
        assertEquals(Boolean.FALSE, missingDisplayRes.get("ok"));
        assertEquals("display_profile_required", missingDisplayRes.get("detail"));
        assertTrue(missingDisplayOps.calls.isEmpty());

        for (Object maximum : new Object[]{"wide", 0}) {
            JSONObject badInputAxis = loadCanonicalRavenProfile();
            badInputAxis.getJSONObject("input").getJSONObject("x").put("maximum", maximum);
            RecordingOps badInputOps = new RecordingOps();
            Map<String, Object> badInputRes = DeviceProfileManager.apply(
                    null, badInputAxis.toString(), false, true, badInputOps);
            assertEquals(Boolean.FALSE, badInputRes.get("ok"));
            assertEquals(Boolean.FALSE, badInputRes.get("validated"));
            assertTrue(badInputOps.calls.isEmpty());
        }
    }

    @Test public void applyPersistsDurableEffectiveCandidateBeforeAnyPartialMutations() throws Exception {
        JSONObject profile = loadCanonicalRavenProfile();
        JSONObject ids = profile.getJSONObject("ids");
        ids.put("android_id", "0123456789abcdef");
        ids.put("boot_id", "11111111-2222-4333-8444-555555555555");
        ids.put("serial", "1A2B3C4D5E6F");
        ids.put("imei", "351804611234561");
        ids.put("imeisv", "01");

        RecordingOps ops = new RecordingOps();
        Map<String, Object> result = DeviceProfileManager.apply(null, profile.toString(), false, false, ops);
        assertEquals(Boolean.TRUE, result.get("ok"));
        assertEquals(Boolean.TRUE, result.get("accepted"));

        int effectiveIdx = -1;
        int firstLeafStageIdx = -1;
        int androidIdIdx = -1;
        int persistPropIdx = -1;
        int wmIdx = -1;
        int propAreaIdx = -1;
        int propReadbackIdx = -1;
        int inputIdx = -1;
        int overlayApplyIdx = -1;
        int overlayStatusIdx = -1;
        int batteryUpdateIdx = -1;
        int batteryReadbackIdx = -1;
        for (int i = 0; i < ops.calls.size(); i++) {
            String c = ops.calls.get(i);
            if (c.equals("stageEffectiveProfile")) effectiveIdx = i;
            else if (firstLeafStageIdx < 0 && c.contains("d=/data/local/tmp/xenoid-profile;mkdir -p")) firstLeafStageIdx = i;
            else if (androidIdIdx < 0 && c.contains("settings put secure android_id")) androidIdIdx = i;
            else if (persistPropIdx < 0 && c.contains("setprop 'persist.xenoid.")) persistPropIdx = i;
            else if (wmIdx < 0 && c.contains("wm size ")) wmIdx = i;
            else if (c.contains("xenoid-prop-area --identity")) propAreaIdx = i;
            else if (c.contains("getprop ro.product.model")) propReadbackIdx = i;
            else if (c.equals("inputReload")) inputIdx = i;
            else if (c.contains("xenoid-overlay-helper apply")) overlayApplyIdx = i;
            else if (c.contains("xenoid-overlay-helper status-json")) overlayStatusIdx = i;
            else if (c.contains("service call batteryproperties 2")) batteryUpdateIdx = i;
            else if (c.contains("/system/bin/dumpsys -t 1 battery")) batteryReadbackIdx = i;
        }
        assertEquals("effective.json must be persisted FIRST before any partial mutation", 0, effectiveIdx);
        assertTrue("leaf staging must follow durable effective.json", effectiveIdx < firstLeafStageIdx);
        assertTrue("android_id write must follow leaf staging", firstLeafStageIdx < androidIdIdx);
        assertTrue("persist props must follow android_id", androidIdIdx < persistPropIdx);
        assertTrue("wm metrics must follow persist props", persistPropIdx < wmIdx);
        assertTrue("prop-area must follow wm metrics", wmIdx < propAreaIdx);
        assertTrue("prop-area readback must follow prop-area", propAreaIdx < propReadbackIdx);
        assertTrue("inputReload must follow prop-area readback", propReadbackIdx < inputIdx);
        assertTrue("overlay apply must follow inputReload", inputIdx < overlayApplyIdx);
        assertTrue("overlay status-json readback must follow overlay apply", overlayApplyIdx < overlayStatusIdx);
        assertTrue("battery Health update must follow overlay status-json", overlayStatusIdx < batteryUpdateIdx);
        assertTrue("battery proof must follow the one update request", batteryUpdateIdx < batteryReadbackIdx);
        String propAreaCall = ops.calls.get(propAreaIdx);
        assertTrue("prop-area command must seed unset ro.serialno", propAreaCall.contains("setprop ro.serialno '1A2B3C4D5E6F'"));
        assertTrue("prop-area command must seed unset ro.boot.serialno", propAreaCall.contains("setprop ro.boot.serialno '1A2B3C4D5E6F'"));
        String propReadbackCall = ops.calls.get(propReadbackIdx);
        assertTrue("prop-area readback must verify ro.serialno", propReadbackCall.contains("getprop ro.serialno"));
        assertTrue("prop-area readback must verify ro.boot.serialno", propReadbackCall.contains("getprop ro.boot.serialno"));
        assertEquals("1A2B3C4D5E6F", ops.stagedEffectiveProfile.getJSONObject("ids").getString("serial"));
        for (String c : ops.calls) {
            assertFalse("must not restart vendor.health-default", c.contains("vendor.health-default"));
        }
    }

    @Test public void applyWaitsForStableHealthSampleAndBatteryServiceCallback() throws Exception {
        JSONObject profile = loadCanonicalRavenProfile();
        RecordingOps ops = new RecordingOps();
        ops.healthReadbacks.add(healthReadback(propertyReply(68), BATTERY_SERVICE_SAMPLE,
                KERNEL_SAMPLE.replace("POWER_SUPPLY_TEMP=315", "POWER_SUPPLY_TEMP=316")));
        ops.healthReadbacks.add(healthReadback(propertyReply(68),
                BATTERY_SERVICE_SAMPLE.replace("temperature: 315", "temperature: 310"), KERNEL_SAMPLE));

        Map<String, Object> result = DeviceProfileManager.apply(null, profile.toString(), false, false, ops);
        assertEquals(Boolean.TRUE, result.get("accepted"));
        assertEquals(3, ops.calls.stream().filter(c -> c.contains("/system/bin/dumpsys -t 1 battery")).count());
        assertEquals(1, ops.calls.stream().filter(c -> c.contains("service call batteryproperties 2")).count());
    }

    @Test public void applyRejectsUnprovenHealthReadbackAndRetainsExactCandidate() throws Exception {
        JSONObject profile = loadCanonicalRavenProfile();
        for (String invalid : new String[]{
                "",
                healthReadback("Result: Parcel(NULL)\n", BATTERY_SERVICE_SAMPLE, KERNEL_SAMPLE),
                healthReadback(propertyReply(68).replace("00000000 00000000 00000001",
                        "00000000 fffffffe 00000001"), BATTERY_SERVICE_SAMPLE, KERNEL_SAMPLE),
                healthReadback(propertyReply(68).replace("00000000 00000000 00000001",
                        "00000000 00000000 00000000"), BATTERY_SERVICE_SAMPLE, KERNEL_SAMPLE),
                healthReadback(propertyReply((1L << 32) + 68), BATTERY_SERVICE_SAMPLE, KERNEL_SAMPLE),
                healthReadback(propertyReply(69), BATTERY_SERVICE_SAMPLE, KERNEL_SAMPLE),
                healthReadback(propertyReply(68), BATTERY_SERVICE_SAMPLE.replace("4092", "4092000"), KERNEL_SAMPLE),
                healthReadback(propertyReply(68), BATTERY_SERVICE_SAMPLE.replace("  AC powered:",
                        "  (UPDATES STOPPED -- use 'reset' to restart)\n  AC powered:"), KERNEL_SAMPLE),
        }) {
            RecordingOps ops = new RecordingOps();
            ops.healthReadbacks.add(invalid);
            ops.healthReadbacks.add(""); // No later evidence turns a stale sample into success.
            assertBatteryReadbackFailed(profile, ops);
        }

        // Even coherent consumers are insufficient if they still sample an older profile.
        profile.getJSONObject("battery").put("health", 3);
        RecordingOps oldProfile = new RecordingOps();
        oldProfile.healthReadbacks.add(HEALTH_READBACK);
        oldProfile.healthReadbacks.add("");
        assertBatteryReadbackFailed(profile, oldProfile);
    }

    private static void assertBatteryReadbackFailed(JSONObject profile, RecordingOps ops)
            throws Exception {
        Map<String, Object> result = DeviceProfileManager.apply(null, profile.toString(), false, false, ops);
        assertEquals(Boolean.FALSE, result.get("ok"));
        assertEquals(Boolean.FALSE, result.get("accepted"));
        assertEquals("profile_field_apply_failed", result.get("error"));
        assertEquals("battery_health_readback_failed", result.get("detail"));
        assertEquals(profile.getJSONObject("battery").toString(),
                ops.stagedEffectiveProfile.getJSONObject("battery").toString());
    }

    @Test public void applyReturnsStandardErrorOnReadbackAndHealthFailures() throws Exception {
        JSONObject profile = loadCanonicalRavenProfile();
        JSONObject ids = profile.getJSONObject("ids");
        ids.put("android_id", "0123456789abcdef");
        ids.put("boot_id", "11111111-2222-4333-8444-555555555555");
        ids.put("serial", "1A2B3C4D5E6F");
        ids.put("imei", "351804611234561");
        ids.put("imeisv", "01");

        // 1. prop-area readback failure leaves exact candidate persisted in effective.json
        RecordingOps propFail = new RecordingOps();
        propFail.failOnSubstring = "getprop ro.product.model";
        Map<String, Object> r1 = DeviceProfileManager.apply(null, profile.toString(), false, false, propFail);
        assertEquals(Boolean.FALSE, r1.get("ok"));
        assertEquals(Boolean.FALSE, r1.get("accepted"));
        assertEquals("profile_field_apply_failed", r1.get("error"));
        assertEquals("profile_prop_area_readback_failed", r1.get("detail"));
        assertTrue("exact candidate must already be persisted before partial mutations", propFail.stagedEffectiveProfile != null);

        // 2. overlay status-json reports ok:false even with exit 0
        RecordingOps overlayBadJson = new RecordingOps();
        overlayBadJson.overlayStatusStdout = "{\"ok\":false,\"expectedCount\":10,\"activeCount\":9,\"missingCount\":1,\"duplicateCount\":0,\"targets\":[]}";
        Map<String, Object> r2 = DeviceProfileManager.apply(null, profile.toString(), false, false, overlayBadJson);
        assertEquals(Boolean.FALSE, r2.get("ok"));
        assertEquals(Boolean.FALSE, r2.get("accepted"));
        assertEquals("profile_field_apply_failed", r2.get("error"));
        assertEquals("profile_overlay_status_failed", r2.get("detail"));

        // 3. battery Health refresh non-zero exit
        RecordingOps healthFail = new RecordingOps();
        healthFail.failOnSubstring = "service call batteryproperties 2";
        Map<String, Object> r3 = DeviceProfileManager.apply(null, profile.toString(), false, false, healthFail);
        assertEquals(Boolean.FALSE, r3.get("ok"));
        assertEquals(Boolean.FALSE, r3.get("accepted"));
        assertEquals("profile_field_apply_failed", r3.get("error"));
        assertEquals("battery_health_refresh_failed", r3.get("detail"));

        // 4. failure during stageEffectiveProfile performs ZERO partial mutations
        RecordingOps stageEx = new RecordingOps();
        stageEx.failStageEffective = true;
        Map<String, Object> r4 = DeviceProfileManager.apply(null, profile.toString(), false, false, stageEx);
        assertEquals(Boolean.FALSE, r4.get("ok"));
        assertEquals(Boolean.FALSE, r4.get("accepted"));
        assertEquals("profile_field_apply_failed", r4.get("error"));
        assertEquals("effective_profile_publish_failed", r4.get("detail"));
        assertEquals("only stageEffectiveProfile should have been attempted", 1, stageEx.calls.size());
        assertEquals("stageEffectiveProfile", stageEx.calls.get(0));

        // 5. stageEffectiveProfile returning ok:false performs ZERO partial mutations
        RecordingOps stageFalse = new RecordingOps();
        stageFalse.returnStageEffectiveFalse = true;
        Map<String, Object> r5 = DeviceProfileManager.apply(null, profile.toString(), false, false, stageFalse);
        assertEquals(Boolean.FALSE, r5.get("ok"));
        assertEquals(Boolean.FALSE, r5.get("accepted"));
        assertEquals("profile_field_apply_failed", r5.get("error"));
        assertEquals("effective_profile_publish_failed", r5.get("detail"));
        assertEquals(1, stageFalse.calls.size());
        assertEquals("stageEffectiveProfile", stageFalse.calls.get(0));

        // 6. post-publish wm failure leaves exact durable candidate in effective.json for up resume
        RecordingOps wmFail = new RecordingOps();
        wmFail.failOnSubstring = "wm size ";
        Map<String, Object> r6 = DeviceProfileManager.apply(null, profile.toString(), false, false, wmFail);
        assertEquals(Boolean.FALSE, r6.get("ok"));
        assertEquals(Boolean.FALSE, r6.get("accepted"));
        assertEquals("profile_field_apply_failed", r6.get("error"));
        assertEquals("display_metrics_apply_failed", r6.get("detail"));
        assertTrue(wmFail.stagedEffectiveProfile != null);
        assertEquals("1A2B3C4D5E6F", wmFail.stagedEffectiveProfile.getJSONObject("ids").getString("serial"));
    }

    private static JSONObject loadArchetypeProfile(String id) throws Exception {
        Path path = Paths.get("../../data/archetypes/" + id + ".json").toAbsolutePath().normalize();
        if (!Files.exists(path)) {
            path = Paths.get("../data/archetypes/" + id + ".json").toAbsolutePath().normalize();
        }
        return new JSONObject(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
    }

    private static String healthReadbackForBattery(JSONObject battery) throws Exception {
        long fullUah = battery.getLong("chargeFullUah");
        long designUah = battery.getLong("chargeFullDesignUah");
        long counter = fullUah * 68L / 100L;
        String kernel = "POWER_SUPPLY_NAME=battery\n"
                + "POWER_SUPPLY_STATUS=Discharging\nPOWER_SUPPLY_HEALTH=Good\n"
                + "POWER_SUPPLY_PRESENT=1\nPOWER_SUPPLY_TECHNOLOGY=" + battery.getString("technology") + "\n"
                + "POWER_SUPPLY_CAPACITY=68\n"
                + "POWER_SUPPLY_VOLTAGE_NOW=4092000\nPOWER_SUPPLY_TEMP=315\nPOWER_SUPPLY_CURRENT_NOW=-420000\n"
                + "POWER_SUPPLY_CHARGE_FULL_DESIGN=" + designUah + "\n"
                + "POWER_SUPPLY_CHARGE_FULL=" + fullUah + "\n"
                + "POWER_SUPPLY_CHARGE_COUNTER=" + counter + "\nac=0\nusb=0\nwireless=0\n";
        String consumer = "Current Battery Service state:\n"
                + "  AC powered: false\n  USB powered: false\n  Wireless powered: false\n"
                + "  Charge counter: " + counter + "\n  status: 3\n  health: 2\n  present: true\n"
                + "  level: 68\n  scale: 100\n  voltage: 4092\n  temperature: 315\n  technology: "
                + battery.getString("technology") + "\n";
        return kernel + "---\n" + propertyReply(68) + "---\n" + propertyReply(3) + "---\n"
                + propertyReply(counter) + "---\n" + propertyReply(-420000) + "---\n"
                + consumer + "---\n" + kernel;
    }

    @Test public void applyAcceptsMultiClusterQualcommAndArmv9ArchetypesAndStagesKernelAndCpuFields()
            throws Exception {
        String[][] cases = new String[][]{
            {"pixel-8-pro-a15", "9", "ttySAC0", "Tue Jan 21 13:39:43 UTC 2025", "UFS 3.1", "/dev/block/platform/13200000.ufs/by-name/userdata"},
            {"pixel-9-pro-a16", "8", "ttySAC0", "Wed Mar 12 13:40:07 UTC 2025", "UFS 3.1", "/dev/block/platform/13200000.ufs/by-name/userdata"},
            {"nothing-phone-1", "8", "ttyMSM0", "Wed Apr 9 18:22:10 CST 2025", "UFS 3.1", "/dev/block/platform/soc/1d84000.ufshc/by-name/userdata"},
            {"fairphone-5", "8", "ttyMSM0", "Mon Aug 31 12:00:00 UTC 2026", "UFS 2.2", "/dev/block/platform/soc/1d84000.ufshc/by-name/userdata"},
            {"xperia-10-vi", "8", "ttyMSM0", "Fri Jul 10 14:30:00 UTC 2026", "UFS 2.2", "/dev/block/platform/soc/1d84000.ufshc/by-name/userdata"},
        };
        for (String[] tc : cases) {
            String id = tc[0];
            JSONObject profile = loadArchetypeProfile(id);
            RecordingOps ops = new RecordingOps();
            ops.healthReadbacks.add(healthReadbackForBattery(profile.getJSONObject("battery")));
            Map<String, Object> res = DeviceProfileManager.apply(null, profile.toString(), true, false, ops);
            assertEquals("archetype " + id + " failed: " + res.get("detail"), Boolean.TRUE, res.get("ok"));
            String allCalls = String.join("\n", ops.calls);
            assertTrue(id + " missing cpu_count=" + tc[1],
                    allCalls.contains("'" + tc[1] + "\n' > \"$d/.cpu_count.tmp\""));
            assertTrue(id + " missing kernel_tty=" + tc[2],
                    allCalls.contains("'" + tc[2] + "\n' > \"$d/.kernel_tty.tmp\""));
            assertTrue(id + " missing kernel_version_date=" + tc[3],
                    allCalls.contains("'" + tc[3] + "\n' > \"$d/.kernel_version_date.tmp\""));
            assertTrue(id + " missing storage_technology=" + tc[4],
                    allCalls.contains("'" + tc[4] + "\n' > \"$d/.storage_technology.tmp\""));
            assertTrue(id + " missing storage_mountSource=" + tc[5],
                    allCalls.contains("'" + tc[5] + "\n' > \"$d/.storage_mountSource.tmp\""));
        }

        // Explicit UFS 4.0 storage technology must also pass validation
        JSONObject ufs40 = loadArchetypeProfile("pixel-9-pro-a16");
        ufs40.getJSONObject("storage").put("technology", "UFS 4.0");
        RecordingOps ufs40Ops = new RecordingOps();
        Map<String, Object> ufs40Res = DeviceProfileManager.apply(null, ufs40.toString(), false, true, ufs40Ops);
        assertEquals(Boolean.TRUE, ufs40Res.get("ok"));

        // Non-monotonic cluster max frequency (e.g. prime core slower than middle cluster) must fail closed
        JSONObject nonMonotonic = loadArchetypeProfile("nothing-phone-1");
        nonMonotonic.getJSONObject("cpu").getJSONArray("cores").getJSONObject(7)
                .put("maximumFrequencyKhz", 2100000);
        RecordingOps badClusterOps = new RecordingOps();
        Map<String, Object> badRes = DeviceProfileManager.apply(null, nonMonotonic.toString(), false, true, badClusterOps);
        assertEquals(Boolean.FALSE, badRes.get("ok"));
        assertTrue(String.valueOf(badRes.get("detail")).contains("cpu_cluster_inconsistent:7"));
        assertTrue(badClusterOps.calls.isEmpty());

        // > 4 distinct clusters must fail closed
        JSONObject fiveClusters = loadArchetypeProfile("nothing-phone-1");
        org.json.JSONArray cores = fiveClusters.getJSONObject("cpu").getJSONArray("cores");
        for (int i = 0; i < 5; i++) {
            cores.getJSONObject(i).put("minimumFrequencyKhz", 300000);
            cores.getJSONObject(i).put("maximumFrequencyKhz", 1800000 + i * 100000);
            cores.getJSONObject(i).put("model", "CoreCluster" + i);
        }
        RecordingOps fiveOps = new RecordingOps();
        Map<String, Object> fiveRes = DeviceProfileManager.apply(null, fiveClusters.toString(), false, true, fiveOps);
        assertEquals(Boolean.FALSE, fiveRes.get("ok"));
        assertTrue(String.valueOf(fiveRes.get("detail")).contains("cpu_cluster_inconsistent:"));
        assertTrue(fiveOps.calls.isEmpty());
    }
}
