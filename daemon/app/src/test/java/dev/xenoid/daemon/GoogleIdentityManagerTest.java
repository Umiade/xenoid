package dev.xenoid.daemon;

import static org.junit.Assert.*;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.Test;

public class GoogleIdentityManagerTest {
    private static final String OLD = "1".repeat(64);
    private static final String NEW = "2".repeat(64);

    private static Map<String, Object> identity(String gsf) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("offlineSeeded", false);
        out.put("gsfAndroidIdPresent", true);
        out.put("gsfAndroidIdSha256", gsf);
        return out;
    }

    @Test public void checkinRequiresFreshIdBeforeDeadline() {
        AtomicLong now = new AtomicLong();
        Map<String, Object> result = GoogleIdentityManager.awaitOnlineIdentity(
                OLD, 2000, now::get,
                () -> identity(now.get() == 0 ? OLD : NEW), now::addAndGet);
        assertEquals(NEW, result.get("gsfAndroidIdSha256"));
        assertEquals(1000, now.get());
        now.set(0);
        result = GoogleIdentityManager.awaitOnlineIdentity(
                OLD, 2000, now::get, () -> identity(OLD), now::addAndGet);
        assertEquals(false, result.get("ok"));
        assertEquals(2000, now.get());
        now.set(0);
        result = GoogleIdentityManager.awaitOnlineIdentity(OLD, 2000, now::get,
                () -> { now.set(2000); return identity(NEW); }, now::addAndGet);
        assertEquals(false, result.get("ok"));
    }

    @Test public void interruptionNeverAcceptsPartialIdentity() {
        Map<String, Object> result = GoogleIdentityManager.awaitOnlineIdentity(
                OLD, 2000, () -> 0L, () -> identity(OLD),
                ms -> { throw new InterruptedException(); });
        assertEquals("google_online_checkin_failed", result.get("error"));
        assertTrue(Thread.interrupted());
    }

    @Test public void compactPreferencesPreserveUnrelatedData() throws Exception {
        String prefs = "<map><boolean name='checkin_enable_service' value='false'/><string name='account'>keep&amp;safe</string><boolean name='gcm_enable_mcs_service' value='false'/></map>";
        String enabled = new String(GoogleIdentityManager.onlinePreferences(prefs), StandardCharsets.UTF_8);
        assertTrue(enabled.contains("keep&amp;safe"));
        String checkin = "<map><long value='123' name='androidId'/><long name='securityToken' value='-456'/><long name='lastCheckin' value='789'/></map>";
        assertTrue(GoogleIdentityManager.onlineIdentityRecordsValid(checkin, enabled, "123"));
        assertFalse(GoogleIdentityManager.onlineIdentityRecordsValid(checkin, enabled, "124"));
        assertFalse(GoogleIdentityManager.onlineIdentityRecordsValid(checkin.replace("-456", "0"), enabled, "123"));
        assertFalse(GoogleIdentityManager.onlineIdentityRecordsValid(checkin.replace("789", "0"), enabled, "123"));
        assertFalse(GoogleIdentityManager.onlineIdentityRecordsValid(checkin.replace("</map>", "<long name='androidId' value='123'/></map>"), enabled, "123"));
        assertThrows(Exception.class, () -> GoogleIdentityManager.onlinePreferences("<!DOCTYPE map [<!ENTITY x SYSTEM 'urn:example:xxe'>]><map><string name='x'>&x;</string></map>"));
    }
}
