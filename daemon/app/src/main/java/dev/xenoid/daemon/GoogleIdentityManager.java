package dev.xenoid.daemon;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.database.Cursor;
import android.net.Uri;
import android.os.IBinder;
import android.os.Parcel;
import android.os.RemoteException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Keeps microG's app-facing GAID live and publishes the journaled GSF ID.
 *
 * <p>Durability model for the pinned microG build: MemoryAdvertisingIdConfiguration
 * holds the GAID only in memory (a fresh random UUID minted by its constructor),
 * and its binder surface exposes read/reset/global-limit operations only — there is
 * no exact-ID setter, so an exact GAID can never be reapplied after the GMS process
 * dies.  The truthful guarantee is therefore nonzero self-heal: whenever the
 * offline-seeded marker exists, every construction/rebind/status clears the global
 * ad-tracking limit and requires a nonzero, well-formed GAID before reporting
 * success; a recreated GMS process simply mints a fresh random GAID, which is an
 * acceptable new observation.  The reported advertisingIdSha256 is always an
 * observation of the live service, never a replayed stored value.  The GSF Android
 * ID stays the exact, fixed target seeded into gservices.db and the protected
 * /data/local/tmp/xenoid-profile/gsf_android_id marker, and status fails closed if
 * the provider value diverges from that marker.
 *
 * <p>All operations are serialized on opLock end to end: the offline seed rewrites
 * microG state under force-stop, so no concurrent status may bind or read during
 * that window, and concurrent activates cannot share the fixed staging names.
 * Binder state is generation-guarded per connection: callbacks from a superseded
 * connection can never clear the live binder of its replacement.
 */
final class GoogleIdentityManager implements AutoCloseable {
    static final String SCHEMA = "dev.xenoid.google-identity/v1";
    private static final String GMS_PACKAGE = "com.google.android.gms";
    private static final String AD_ACTION =
            "com.google.android.gms.ads.identifier.service.START";
    private static final String AD_DESCRIPTOR =
            "com.google.android.gms.ads.identifier.internal.IAdvertisingIdService";
    private static final String EMPTY_AD_ID =
            "00000000-0000-0000-0000-000000000000";
    private static final Uri GSERVICES =
            Uri.parse("content://com.google.android.gsf.gservices");
    private static final String GSERVICES_CHANGED_ACTION =
            "com.google.gservices.intent.action.GSERVICES_CHANGED";
    private static final String CHECKIN_TRIGGER_ACTION =
            "android.server.checkin.CHECKIN";
    private static final String CHECKIN_TRIGGER_COMPONENT =
            "com.google.android.gms/org.microg.gms.checkin.TriggerReceiver";
    private static final String ONLINE_CHECKIN_MODE = "online-checkin";
    private static final long DEFAULT_ONLINE_CHECKIN_TIMEOUT_MS = 60_000L;
    private static final long MIN_ONLINE_CHECKIN_TIMEOUT_MS = 1_000L;
    private static final long MAX_PREFERENCES_BYTES = 65536L;
    private static final long ONLINE_CHECKIN_POLL_MS = 1_000L;
    private static final long BIND_TIMEOUT_MS = 10_000L;
    private static final long HEAL_INITIAL_BACKOFF_MS = 250L;
    private static final long HEAL_MAX_BACKOFF_MS = 10_000L;

    private final Context context;
    private final Object opLock = new Object();
    private final Object lock = new Object();
    private final ExecutorService healer;
    private BinderConnection activeConnection;
    private IBinder advertisingBinder;
    private boolean binding;
    private boolean closed;
    private boolean healScheduled;
    private boolean healRequested;
    private long generation;

    /**
     * One connection per bind attempt.  Callbacks carry the generation captured at
     * bind time and only mutate shared state while this connection is still the
     * active one for that generation, so a late disconnect/death callback from a
     * pre-activate connection cannot tear down its replacement.  Every registration
     * is released exactly once via release(), whichever path retires it.
     */
    private final class BinderConnection implements ServiceConnection, IBinder.DeathRecipient {
        private final long bindGeneration;
        private final java.util.concurrent.atomic.AtomicBoolean released =
                new java.util.concurrent.atomic.AtomicBoolean();

        BinderConnection(long bindGeneration) {
            this.bindGeneration = bindGeneration;
        }

        /** Exactly-once unregistration; safe from any callback or cleanup path. */
        void release() {
            if (released.compareAndSet(false, true)) {
                try {
                    context.unbindService(this);
                } catch (Throwable ignored) {
                }
            }
        }

        @Override public void onServiceConnected(ComponentName name, IBinder service) {
            IBinder usable = service;
            if (usable != null) {
                try {
                    usable.linkToDeath(this, 0);
                } catch (RemoteException died) {
                    usable = null;
                }
            }
            IBinder unlink = null;
            boolean dropConnection = false;
            boolean heal = false;
            synchronized (lock) {
                if (closed || activeConnection != this || bindGeneration != generation) {
                    // Superseded registration: never touch live state, but unlink
                    // the delivered binder and drop the connection we registered.
                    unlink = usable;
                    dropConnection = true;
                } else {
                    binding = false;
                    if (usable != null) {
                        // Success does not bump the generation: in-flight awaiters
                        // captured it and accept exactly this binder.
                        advertisingBinder = usable;
                    } else {
                        // Dead on arrival: invalidate awaiters, drop registration.
                        advertisingBinder = null;
                        generation++;
                        activeConnection = null;
                        dropConnection = true;
                        heal = true;
                    }
                    lock.notifyAll();
                }
            }
            if (unlink != null) {
                try {
                    unlink.unlinkToDeath(this, 0);
                } catch (Throwable ignored) {
                }
            }
            if (dropConnection) release();
            if (heal) scheduleHeal();
        }

        @Override public void onServiceDisconnected(ComponentName name) {
            lost(this);
        }

        @Override public void onBindingDied(ComponentName name) {
            lost(this);
        }

        @Override public void onNullBinding(ComponentName name) {
            lost(this);
        }

        @Override public void binderDied() {
            lost(this);
        }
    }

    GoogleIdentityManager(Context context) {
        this.context = context.getApplicationContext();
        healer = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "xenoid-google-identity");
            thread.setDaemon(true);
            return thread;
        });
        scheduleHeal();
    }

    Map<String, Object> status() {
        synchronized (opLock) {
            return observe(false, null);
        }
    }

    /**
     * Strictly observational read for host snapshots and preflight.  It never
     * binds/starts GMS, mutates rootd/profile/provider state, resets GAID/LAT, or
     * invalidates caches; no already-live binder means unavailable.  It proves the
     * exact pinned provider surface, reads the protected offline marker, and, when
     * the marker is present, fails unless the live GSF provider exposes that exact
     * value.  Thus an old nonempty marker can never make a provider-write-before-
     * marker crash window look committed.
     */
    Map<String, Object> inspect() {
        synchronized (opLock) {
            Map<String, Object> seedState = RootHelper.offlineGoogleIdentitySeeded();
            if (!Boolean.TRUE.equals(seedState.get("ok"))) {
                return failure(errorCode(seedState, "google_identity_unavailable"));
            }
            boolean offlineSeeded = Boolean.TRUE.equals(seedState.get("seeded"));
            String seededGsf = offlineSeeded
                    ? (String) seedState.get("gsfAndroidId") : null;
            boolean onlineCheckin = false;
            if (!offlineSeeded) {
                Map<String, Object> modeState = onlineCheckinModeState();
                if (!Boolean.TRUE.equals(modeState.get("ok"))) {
                    return failure(errorCode(modeState, "google_identity_unavailable"));
                }
                onlineCheckin = Boolean.TRUE.equals(modeState.get("onlineCheckin"));
            }
            Map<String, Object> surface = RootHelper.googleProviderSurface();
            if (!Boolean.TRUE.equals(surface.get("pinned"))) {
                return failure(errorCode(surface, "google_identity_unavailable"));
            }
            IBinder binder;
            synchronized (lock) {
                if (closed) return failure("google_identity_unavailable");
                binder = advertisingBinder;
            }
            if (binder == null || !binder.isBinderAlive() || !binder.pingBinder()) {
                return failure("google_identity_service_unavailable");
            }
            try {
                String advertisingId = readAdvertisingId(binder);
                if (!wellFormedAdvertisingId(advertisingId)
                        || (offlineSeeded || onlineCheckin)
                                && EMPTY_AD_ID.equals(advertisingId)) {
                    return failure("google_identity_advertising_id_invalid");
                }
                String gsfAndroidId = readGsfAndroidId();
                boolean gsfPresent = validGsfAndroidId(gsfAndroidId);
                if (offlineSeeded && (!gsfPresent || !seededGsf.equals(gsfAndroidId))) {
                    return failure("google_identity_gsf_id_invalid");
                }
                if (onlineCheckin && !onlineCheckinDurable(gsfAndroidId)) {
                    return failure("google_online_checkin_failed");
                }
                return success(
                        advertisingId, gsfPresent ? gsfAndroidId : null, offlineSeeded);
            } catch (Throwable ignored) {
                return failure("google_identity_unavailable");
            }
        }
    }
    Map<String, Object> activate(String gsfAndroidId) {
        if (!validGsfAndroidId(gsfAndroidId)) {
            return failure("google_identity_target_invalid");
        }
        synchronized (opLock) {
            if (closed) {
                return failure("google_identity_unavailable");
            }
            Map<String, Object> surface = RootHelper.googleProviderSurface();
            if (!Boolean.TRUE.equals(surface.get("pinned"))) {
                return failure(errorCode(surface, "google_identity_unavailable"));
            }
            disconnect();
            Map<String, Object> seeded = RootHelper.seedGoogleIdentity(gsfAndroidId);
            if (!Boolean.TRUE.equals(seeded.get("ok"))) {
                return failure("google_identity_seed_failed");
            }
            if (!clearOnlineCheckinMarker()) return failure("google_identity_seed_failed");
            try {
                IBinder binder = awaitAdvertisingBinder();
                if (binder == null) {
                    return failure("google_identity_service_unavailable");
                }
                String reset = resetAdvertisingId(binder);
                setAdTrackingLimitedGlobally(binder, false);
                String current = readAdvertisingId(binder);
                if (!validAdvertisingId(reset)
                        || !validAdvertisingId(current)
                        || !reset.equals(current)) {
                    return failure("google_identity_advertising_id_invalid");
                }
            } catch (Throwable ignored) {
                return failure("google_identity_unavailable");
            }
            return observe(true, gsfAndroidId);
        }
    }

    /**
     * Opt-in online check-in rotation for pinned microG: clears the offline
     * GSF marker, checkin.xml, gservices.db android_id, and stale GCM
     * registrations while GmsCore is force-stopped (preserving unrelated user
     * and microG data), enables checkin + MCS services, triggers microG's real
     * Checkin TriggerReceiver, resets GAID, and polls until a fresh server-
     * assigned GSF ID differing from {@code previousGsfSha256} is observed.
     * Never falls back to offline seeding on timeout or network failure.
     */
    Map<String, Object> activateOnlineCheckin(String previousGsfSha256, long timeoutMs) {
        try (RootHelper.ConnectionHandle handle = RootHelper.newConnectionHandle();
                RootHelper.ConnectionScope scope = RootHelper.bindConnectionHandle(handle)) {
            handle.setTimeoutCapMs((int) Math.max(0, Math.min(DEFAULT_ONLINE_CHECKIN_TIMEOUT_MS, timeoutMs)));
            return runOnlineCheckin(previousGsfSha256, timeoutMs);
        }
    }

    private Map<String, Object> runOnlineCheckin(String previousGsfSha256, long timeoutMs) {
        if (previousGsfSha256 == null || !previousGsfSha256.matches("[0-9a-f]{64}")) {
            return failure("google_identity_target_invalid");
        }
        if (timeoutMs < MIN_ONLINE_CHECKIN_TIMEOUT_MS || timeoutMs > DEFAULT_ONLINE_CHECKIN_TIMEOUT_MS) {
            return failure("google_identity_target_invalid");
        }
        synchronized (opLock) {
            if (closed) {
                return failure("google_identity_unavailable");
            }
            Map<String, Object> surface = RootHelper.googleProviderSurface();
            if (!Boolean.TRUE.equals(surface.get("pinned"))) {
                return failure(errorCode(surface, "google_identity_unavailable"));
            }
            long deadline = android.os.SystemClock.elapsedRealtime() + timeoutMs;
            Map<String, Object> mode = onlineCheckinModeState();
            if (!Boolean.TRUE.equals(mode.get("ok"))) {
                return failure(errorCode(mode, "google_online_checkin_failed"));
            }
            if (Boolean.TRUE.equals(mode.get("onlineCheckin"))) {
                Map<String, Object> existing = status();
                if (android.os.SystemClock.elapsedRealtime() < deadline
                        && Boolean.TRUE.equals(existing.get("ok"))
                        && !previousGsfSha256.equals(existing.get("gsfAndroidIdSha256"))) {
                    if (!invalidateGoogleServicesCaches()) return failure("google_identity_cache_invalidation_failed");
                    return existing;
                }
            }
            disconnect();
            Map<String, Object> prepared = prepareOnlineCheckinState();
            if (!Boolean.TRUE.equals(prepared.get("ok"))) {
                return failure("google_online_checkin_failed");
            }
            Map<String, Object> trigger = RootHelper.exec(
                    "am broadcast -a " + CHECKIN_TRIGGER_ACTION
                            + " -n " + CHECKIN_TRIGGER_COMPONENT);
            if (!Boolean.TRUE.equals(trigger.get("ok"))) {
                return failure("google_online_checkin_failed");
            }
            String advertisingId;
            try {
                IBinder binder = awaitAdvertisingBinder();
                if (binder == null) {
                    return failure("google_identity_service_unavailable");
                }
                String reset = resetAdvertisingId(binder);
                setAdTrackingLimitedGlobally(binder, false);
                advertisingId = readAdvertisingId(binder);
                if (!validAdvertisingId(reset)
                        || !validAdvertisingId(advertisingId)
                        || !reset.equals(advertisingId)) {
                    return failure("google_identity_advertising_id_invalid");
                }
            } catch (Throwable ignored) {
                return failure("google_identity_unavailable");
            }
            Map<String, Object> accepted = awaitOnlineIdentity(previousGsfSha256, deadline,
                    android.os.SystemClock::elapsedRealtime, this::inspect, Thread::sleep);
            if (Boolean.TRUE.equals(accepted.get("ok")) && !invalidateGoogleServicesCaches()) {
                return failure("google_identity_cache_invalidation_failed");
            }
            return accepted;
        }
    }

    interface CheckinSleeper { void sleep(long ms) throws InterruptedException; }

    static Map<String, Object> awaitOnlineIdentity(String previousGsf, long deadline,
            java.util.function.LongSupplier clock,
            java.util.function.Supplier<Map<String, Object>> inspect,
            CheckinSleeper sleeper) {
        while (clock.getAsLong() < deadline) {
            Map<String, Object> value = inspect.get();
            if (clock.getAsLong() >= deadline) break;
            if (Boolean.TRUE.equals(value.get("ok"))
                    && Boolean.FALSE.equals(value.get("offlineSeeded"))
                    && Boolean.TRUE.equals(value.get("gsfAndroidIdPresent"))
                    && value.get("gsfAndroidIdSha256") instanceof String
                    && ((String) value.get("gsfAndroidIdSha256")).matches("[0-9a-f]{64}")
                    && !previousGsf.equals(value.get("gsfAndroidIdSha256"))) return value;
            long remaining = deadline - clock.getAsLong();
            if (remaining <= 0) break;
            try {
                sleeper.sleep(Math.min(ONLINE_CHECKIN_POLL_MS, remaining));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return failure("google_online_checkin_failed");
    }

    /** Preserve every unrelated preference even in compact one-line XML. */
    static byte[] onlinePreferences(String xml) throws Exception {
        Document doc = preferenceDocument(xml);
        Element root = doc.getDocumentElement();
        if (!"map".equals(root.getTagName())) throw new IllegalArgumentException("invalid preferences");
        for (String key : new String[]{"checkin_enable_service", "gcm_enable_mcs_service"}) {
            NodeList children = root.getChildNodes();
            for (int i = children.getLength() - 1; i >= 0; i--) {
                Node node = children.item(i);
                if (node instanceof Element && key.equals(((Element) node).getAttribute("name"))) {
                    root.removeChild(node);
                }
            }
            Element enabled = doc.createElement("boolean");
            enabled.setAttribute("name", key);
            enabled.setAttribute("value", "true");
            root.appendChild(enabled);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        TransformerFactory.newInstance().newTransformer().transform(new DOMSource(doc), new StreamResult(out));
        if (out.size() > 65536) throw new IllegalArgumentException("preferences too large");
        return out.toByteArray();
    }

    static boolean onlineIdentityRecordsValid(String checkin, String preferences, String gsf) {
        try {
            Map<String, Element> records = preferenceRecords(checkin);
            Map<String, Element> prefs = preferenceRecords(preferences);
            for (String key : new String[]{"androidId", "securityToken", "lastCheckin"}) {
                if (!records.containsKey(key) || !"long".equals(records.get(key).getTagName())) return false;
            }
            if (!gsf.equals(records.get("androidId").getAttribute("value"))
                    || Long.parseLong(records.get("securityToken").getAttribute("value")) == 0
                    || Long.parseLong(records.get("lastCheckin").getAttribute("value")) <= 0) return false;
            for (String key : new String[]{"checkin_enable_service", "gcm_enable_mcs_service"}) {
                if (!prefs.containsKey(key) || !"boolean".equals(prefs.get(key).getTagName())
                        || !"true".equals(prefs.get(key).getAttribute("value"))) return false;
            }
            return true;
        } catch (Exception invalid) {
            return false;
        }
    }

    private static Map<String, Element> preferenceRecords(String xml) throws Exception {
        Element root = preferenceDocument(xml).getDocumentElement();
        if (!"map".equals(root.getTagName())) throw new IllegalArgumentException();
        Map<String, Element> records = new LinkedHashMap<>();
        NodeList children = root.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            if (!(children.item(i) instanceof Element)) continue;
            Element value = (Element) children.item(i);
            String name = value.getAttribute("name");
            if (name.isEmpty() || records.put(name, value) != null) throw new IllegalArgumentException();
        }
        return records;
    }

    private static Document preferenceDocument(String xml) throws Exception {
        byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_PREFERENCES_BYTES || xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY")) {
            throw new IllegalArgumentException("invalid preferences");
        }
        // Android's Harmony parser does not implement Xerces-specific feature
        // URIs. Without a DTD no external or recursively defined entity exists.
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(new ByteArrayInputStream(bytes));
    }

    private static boolean onlineCheckinDurable(String gsf) {
        if (!validGsfAndroidId(gsf)) return false;
        Map<String, Object> read = RootHelper.exec(
                "p=/data/user/0/com.google.android.gms;s=$p/shared_prefs;"
                        + "test -d $p;test ! -L $p;test -d $s;test ! -L $s;"
                        + "u=$(stat -c %u $p);"
                        + "for f in $s/checkin.xml $s/com.google.android.gms_preferences.xml;do "
                        + "test -f $f;test ! -L $f;test $(stat -c %h $f) = 1;test $(stat -c %u $f) = $u;"
                        + "test $(stat -c %s $f) -le 65536;base64 -w 0 $f;printf '\\n';done");
        if (!Boolean.TRUE.equals(read.get("ok"))) return false;
        try {
            String[] rows = String.valueOf(read.get("stdout")).split("\n");
            if (rows.length != 2) return false;
            String checkin = new String(java.util.Base64.getDecoder().decode(rows[0]), StandardCharsets.UTF_8);
            String prefs = new String(java.util.Base64.getDecoder().decode(rows[1]), StandardCharsets.UTF_8);
            return onlineIdentityRecordsValid(checkin, prefs, gsf);
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }

    private static Map<String, Object> onlineCheckinModeState() {
        String command = "x=/data/local/tmp/xenoid-profile;f=$x/google_identity_mode;"
                + "if [ -L $x ];then echo invalid;exit 0;fi;"
                + "if [ ! -e $x ];then echo absent;exit 0;fi;"
                + "if [ ! -d $x ]||[ \"$(readlink -f $x)\" != $x ]"
                + "||[ \"$(stat -c %u:%g:%a $x)\" != 0:0:700 ];then echo invalid;exit 0;fi;"
                + "if [ -L $f ];then echo invalid;exit 0;fi;"
                + "if [ ! -e $f ];then echo absent;exit 0;fi;"
                + "if [ ! -f $f ]||[ \"$(stat -c %h $f)\" != 1 ]"
                + "||[ \"$(stat -c %u:%g:%a $f)\" != 0:0:600 ];then echo invalid;exit 0;fi;"
                + "v=$(cat $f);"
                + "if [ \"$v\" = \"" + ONLINE_CHECKIN_MODE + "\" ];then echo online;else echo invalid;fi";
        Map<String, Object> ran = RootHelper.exec(command);
        Map<String, Object> out = new LinkedHashMap<>();
        if (Boolean.TRUE.equals(ran.get("ok"))) {
            String[] lines = String.valueOf(ran.get("stdout")).split("\n", -1);
            if ("absent".equals(lines[0])) {
                out.put("ok", true);
                out.put("onlineCheckin", false);
                return out;
            }
            if ("online".equals(lines[0])) {
                out.put("ok", true);
                out.put("onlineCheckin", true);
                return out;
            }
            out.put("ok", false);
            out.put("error", "google_identity_mode_invalid");
            return out;
        }
        out.put("ok", false);
        out.put("error", "google_identity_unavailable");
        return out;
    }

    private static boolean clearOnlineCheckinMarker() {
        Map<String, Object> mode = onlineCheckinModeState();
        if (!Boolean.TRUE.equals(mode.get("ok"))) return false;
        if (!Boolean.TRUE.equals(mode.get("onlineCheckin"))) return true;
        return Boolean.TRUE.equals(RootHelper.exec(
                "x=/data/local/tmp/xenoid-profile;rm -f $x/google_identity_mode;sync -f $x").get("ok"));
    }

    private Map<String, Object> prepareOnlineCheckinState() {
        String gservicesMainSql = "BEGIN IMMEDIATE;"
                + "DELETE FROM main WHERE name='android_id';"
                + "COMMIT;PRAGMA wal_checkpoint(TRUNCATE);";
        String gservicesOverridesSql = "BEGIN IMMEDIATE;"
                + "DELETE FROM overrides WHERE name='android_id';"
                + "COMMIT;PRAGMA wal_checkpoint(TRUNCATE);";
        String gcmSql = "BEGIN IMMEDIATE;"
                + "DELETE FROM registrations;"
                + "COMMIT;PRAGMA wal_checkpoint(TRUNCATE);";
        String command = "set -eu;umask 077;"
                + "p=/data/user/0/com.google.android.gms;"
                + "d=$p/databases;s=$p/shared_prefs;"
                + "q=$s/com.google.android.gms_preferences.xml;qb=$q.bak;"
                + "c=$s/checkin.xml;cb=$c.bak;"
                + "b=$d/gservices.db;g=$d/gcmstatus;"
                + "x=/data/local/tmp/xenoid-profile;"
                + "m=$x/gsf_android_id;md=$x/google_identity_mode;mt=$md.tmp;"
                + "qt=$s/.q.x;ct=$s/.c.x;"
                + "[ -d $p ];[ ! -L $p ];[ \"$(readlink -f $p)\" = $p ];"
                + "u=$(stat -c %u $p);gr=$(stat -c %g $p);"
                + "case $u:$gr in ''|*[!0-9:]*) exit 1;;esac;[ $u -gt 0 ];"
                + "vdir(){ [ -d \"$1\" ]&&[ ! -L \"$1\" ]&&[ \"$(readlink -f \"$1\")\" = \"$1\" ];};"
                + "vown(){ o=$(stat -c %u:%g \"$1\");[ \"$o\" = \"$u:$gr\" ]||[ \"$o\" = 0:0 ];};"
                + "vfile(){ [ ! -L \"$1\" ]&&[ -f \"$1\" ]&&[ \"$(stat -c %h \"$1\")\" = 1 ]&&vown \"$1\";};"
                + "pre(){ vdir $p;[ \"$(stat -c %u:%g $p)\" = \"$u:$gr\" ];"
                + "vdir $x;[ \"$(stat -c %u:%g:%a $x)\" = 0:0:700 ];"
                + "for z in $d $s;do if [ -e $z ]||[ -L $z ];then vdir $z;vown $z;fi;done;"
                + "for f in $b $b-journal $b-wal $b-shm $g $g-journal $g-wal $g-shm"
                + " $q $qb $c $cb $qt $ct;do"
                + " if [ -L $f ];then exit 1;fi;if [ -e $f ];then vfile $f;fi;done;"
                + "for f in $m $md $mt;do [ ! -L $f ];if [ -e $f ];then [ -f $f ];"
                + "[ \"$(stat -c %h:%u:%g:%a $f)\" = 1:0:0:600 ];fi;done;};"
                + "pre;am force-stop com.google.android.gms;pre;"
                + "r=$q;[ ! -f $qb ]||r=$qb;"
                + "if [ -f $r ];then test $(stat -c %s $r) -le 65536;cat $r;else printf '<map/>';fi";
        Map<String, Object> preferences = RootHelper.exec(command);
        if (!Boolean.TRUE.equals(preferences.get("ok"))) return preferences;
        File staged = null;
        try {
            byte[] xml = onlinePreferences(String.valueOf(preferences.get("stdout")));
            staged = File.createTempFile(".google-online-", ".xml", context.getNoBackupFilesDir());
            try (FileOutputStream out = new FileOutputStream(staged)) {
                out.write(xml);
                out.flush();
                out.getFD().sync();
            }
            android.system.Os.chmod(staged.getAbsolutePath(), 0600);
            command = command.substring(0, command.indexOf("pre;am force-stop"))
                + "pre;"
                + "a=" + RootHelper.shellQuote(staged.getAbsolutePath()) + ";"
                + "test -f $a;test ! -L $a;test $(stat -c %h $a) = 1;"
                + "test $(stat -c %u $a) = " + android.os.Process.myUid() + ";"
                + "for z in $d $s;do if [ ! -e $z ];then mkdir $z;fi;chown $u:$gr $z;chmod 700 $z;done;"
                + "rm -f $m $c $cb;sync -f $x;sync -f $s;"
                + "cp $a $qt;chown $u:$gr $qt;chmod 660 $qt;restorecon $qt;sync -f $qt;"
                + "mv -f $qt $q;sync -f $q;sync -f $s;rm -f $qb;sync -f $s;"
                + "export ANDROID_DATA=/data ANDROID_ROOT=/system"
                + " ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"
                + " ANDROID_I18N_ROOT=/apex/com.android.i18n;"
                + "if [ -f $b ];then"
                + " if [ \"$(/system/bin/sqlite3 $b \"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='main';\")\" = 1 ];then"
                + "  /system/bin/sqlite3 $b " + RootHelper.shellQuote(gservicesMainSql) + ";fi;"
                + " if [ \"$(/system/bin/sqlite3 $b \"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='overrides';\")\" = 1 ];then"
                + "  /system/bin/sqlite3 $b " + RootHelper.shellQuote(gservicesOverridesSql) + ";fi;"
                + " rm -f $b-journal $b-wal $b-shm;chown $u:$gr $b;chmod 660 $b;"
                + " restorecon $b >/dev/null 2>&1 || true;sync -f $b;fi;"
                + "if [ -f $g ];then"
                + " if [ \"$(/system/bin/sqlite3 $g \"SELECT count(*) FROM sqlite_master WHERE type='table' AND name='registrations';\")\" = 1 ];then"
                + "  /system/bin/sqlite3 $g " + RootHelper.shellQuote(gcmSql) + ";fi;"
                + " rm -f $g-journal $g-wal $g-shm;chown $u:$gr $g;chmod 660 $g;"
                + " restorecon $g >/dev/null 2>&1 || true;sync -f $g;fi;"
                + "sync -f $d;rm -f $mt;printf '%s\\n' '" + ONLINE_CHECKIN_MODE + "' >$mt;"
                + "chown 0:0 $mt;chmod 600 $mt;sync -f $mt;mv -f $mt $md;sync -f $x;"
                + "[ \"$(stat -c %h:%u:%g:%a $md)\" = 1:0:0:600 ]";
            return RootHelper.exec(command);
        } catch (Exception failed) {
            return failure("google_online_checkin_failed");
        } finally {
            if (staged != null) staged.delete();
        }
    }

    /**
     * Invalidates third-party Gservices client caches after a successful offline
     * seed: the provider cannot publish the direct gservices.db edit itself, so
     * already-running consumers would otherwise keep a stale android_id.  Check-in
     * stays disabled, so the broadcast cannot trigger any network check-in.
     */
    private boolean invalidateGoogleServicesCaches() {
        try {
            context.getContentResolver().notifyChange(GSERVICES, null);
        } catch (Throwable ignored) {
            return false;
        }
        Map<String,Object> broadcast = RootHelper.exec(
                "am broadcast -a " + GSERVICES_CHANGED_ACTION);
        return Boolean.TRUE.equals(broadcast.get("ok"));
    }

    private Map<String, Object> observe(boolean requireGsf, String expectedGsf) {
        if (closed) {
            return failure("google_identity_unavailable");
        }
        Map<String, Object> seedState = RootHelper.offlineGoogleIdentitySeeded();
        if (!Boolean.TRUE.equals(seedState.get("ok"))) {
            return failure(errorCode(seedState, "google_identity_unavailable"));
        }
        boolean offlineSeeded = Boolean.TRUE.equals(seedState.get("seeded"));
        String seededGsf = offlineSeeded
                ? (String) seedState.get("gsfAndroidId") : null;
        boolean onlineCheckin = false;
        if (!offlineSeeded) {
            Map<String, Object> modeState = onlineCheckinModeState();
            if (!Boolean.TRUE.equals(modeState.get("ok"))) {
                return failure(errorCode(modeState, "google_identity_unavailable"));
            }
            onlineCheckin = Boolean.TRUE.equals(modeState.get("onlineCheckin"));
        }
        if (offlineSeeded || onlineCheckin) {
            Map<String, Object> surface = RootHelper.googleProviderSurface();
            if (!Boolean.TRUE.equals(surface.get("pinned"))) {
                return failure(errorCode(surface, "google_identity_unavailable"));
            }
        }
        try {
            IBinder binder = awaitAdvertisingBinder();
            if (binder == null) {
                return failure("google_identity_service_unavailable");
            }
            if (offlineSeeded || onlineCheckin) {
                // The exact provider guard ran before bind/start.  Only the
                // pinned MemoryAdvertisingIdConfiguration is mutated here.
                setAdTrackingLimitedGlobally(binder, false);
            }
            String advertisingId = readAdvertisingId(binder);
            if (!wellFormedAdvertisingId(advertisingId)
                    || (offlineSeeded || onlineCheckin)
                            && EMPTY_AD_ID.equals(advertisingId)) {
                return failure("google_identity_advertising_id_invalid");
            }
            String gsfAndroidId = readGsfAndroidId();
            boolean gsfPresent = validGsfAndroidId(gsfAndroidId);
            if (requireGsf && (!gsfPresent || !expectedGsf.equals(gsfAndroidId))) {
                return failure("google_identity_gsf_id_invalid");
            }
            if (offlineSeeded
                    && (!gsfPresent || seededGsf == null || !seededGsf.equals(gsfAndroidId))) {
                return failure("google_identity_gsf_id_invalid");
            }
            if (onlineCheckin && !onlineCheckinDurable(gsfAndroidId)) {
                return failure("google_online_checkin_failed");
            }
            Map<String, Object> result = success(
                    advertisingId, gsfPresent ? gsfAndroidId : null, offlineSeeded);
            if (offlineSeeded) {
                // Idempotent republication on every accepted offline-seeded read,
                // so a crash between seed and invalidation self-repairs on resume.
                if (!invalidateGoogleServicesCaches()) {
                    return failure("google_identity_cache_invalidation_failed");
                }
            }
            return result;
        } catch (Throwable ignored) {
            return failure("google_identity_unavailable");
        }
    }

    /** Runs one deduplicated retry loop after startup or binder/service/process loss. */
    private void scheduleHeal() {
        synchronized (lock) {
            if (closed) return;
            healRequested = true;
            if (healScheduled) return;
            healScheduled = true;
        }
        try {
            healer.execute(this::healUntilStable);
        } catch (Throwable ignored) {
            synchronized (lock) {
                healScheduled = false;
                healRequested = false;
            }
        }
    }

    private boolean gmsPackagePresent() {
        try {
            context.getPackageManager().getPackageInfo(GMS_PACKAGE, 0);
            return true;
        } catch (Throwable absent) {
            return false;
        }
    }

    private boolean retryableHealFailure(Map<String, Object> result) {
        if (Boolean.TRUE.equals(result.get("ok"))) return false;
        String error = errorCode(result, "google_identity_unavailable");
        if ("google_identity_service_unavailable".equals(error) && !gmsPackagePresent()) {
            // provider=none or a removed GMS package makes bindService fail
            // permanently; retrying would spin rootd/bind forever.
            return false;
        }
        return "google_identity_unavailable".equals(error)
                || "google_identity_service_unavailable".equals(error)
                || "google_identity_cache_invalidation_failed".equals(error);
    }

    private void healUntilStable() {
        long backoffMs = HEAL_INITIAL_BACKOFF_MS;
        while (true) {
            synchronized (lock) {
                if (closed) {
                    healScheduled = false;
                    healRequested = false;
                    return;
                }
                healRequested = false;
            }

            Map<String, Object> result;
            try {
                result = status();
            } catch (Throwable ignored) {
                result = failure("google_identity_unavailable");
            }
            if (retryableHealFailure(result)) {
                try {
                    Thread.sleep(backoffMs);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    synchronized (lock) {
                        healScheduled = false;
                        healRequested = false;
                    }
                    return;
                }
                backoffMs = Math.min(HEAL_MAX_BACKOFF_MS, backoffMs * 2L);
                continue;
            }

            synchronized (lock) {
                if (closed) {
                    healScheduled = false;
                    healRequested = false;
                    return;
                }
                if (healRequested) {
                    backoffMs = HEAL_INITIAL_BACKOFF_MS;
                    continue;
                }
                healScheduled = false;
                return;
            }
        }
    }

    /**
     * Invalidates live binder state only when the loss came from the active
     * connection, then unregisters it (onBindingDied requires an explicit unbind
     * before any rebind, and process death must not leak the registration).
     */
    private void lost(BinderConnection source) {
        BinderConnection stale = null;
        synchronized (lock) {
            if (closed || activeConnection != source
                    || source.bindGeneration != generation) {
                return;
            }
            if (advertisingBinder != null) {
                try {
                    advertisingBinder.unlinkToDeath(source, 0);
                } catch (Throwable ignored) {
                }
                advertisingBinder = null;
            }
            binding = false;
            generation++;
            stale = activeConnection;
            activeConnection = null;
            lock.notifyAll();
        }
        if (stale != null) stale.release();
        scheduleHeal();
    }

    private IBinder awaitAdvertisingBinder() throws InterruptedException {
        long deadline = android.os.SystemClock.elapsedRealtime() + BIND_TIMEOUT_MS;
        BinderConnection expired = null;
        IBinder result;
        synchronized (lock) {
            if (closed) return null;
            long expected = generation;
            if (advertisingBinder == null && !binding) {
                BinderConnection candidate = new BinderConnection(generation);
                Intent intent = new Intent(AD_ACTION).setPackage(GMS_PACKAGE);
                boolean requested;
                try {
                    requested = context.bindService(
                            intent, candidate, Context.BIND_AUTO_CREATE);
                } catch (Throwable rejected) {
                    requested = false;
                }
                if (!requested) return null;
                activeConnection = candidate;
                binding = true;
            }
            while (!closed && advertisingBinder == null && expected == generation) {
                long remaining = deadline - android.os.SystemClock.elapsedRealtime();
                if (remaining <= 0) break;
                lock.wait(remaining);
            }
            result = closed || expected != generation ? null : advertisingBinder;
            if (result == null && binding && activeConnection != null) {
                // Never strand a registered connection with binding=true: every
                // later caller would skip bindService and stall to the deadline.
                expired = activeConnection;
                activeConnection = null;
                binding = false;
                generation++;
            }
        }
        if (expired != null) expired.release();
        return result;
    }

    private void setAdTrackingLimitedGlobally(IBinder binder, boolean limited)
            throws Exception {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(AD_DESCRIPTOR);
            data.writeString(context.getPackageName());
            data.writeInt(limited ? 1 : 0);
            if (!binder.transact(4, data, reply, 0)) throw new Exception();
            reply.readException();
        } finally {
            reply.recycle();
            data.recycle();
        }
    }

    private String resetAdvertisingId(IBinder binder) throws Exception {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(AD_DESCRIPTOR);
            data.writeString(context.getPackageName());
            if (!binder.transact(3, data, reply, 0)) throw new Exception();
            reply.readException();
            return reply.readString();
        } finally {
            reply.recycle();
            data.recycle();
        }
    }

    private static String readAdvertisingId(IBinder binder) throws Exception {
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            data.writeInterfaceToken(AD_DESCRIPTOR);
            if (!binder.transact(1, data, reply, 0)) throw new Exception();
            reply.readException();
            return reply.readString();
        } finally {
            reply.recycle();
            data.recycle();
        }
    }

    private String readGsfAndroidId() {
        try (Cursor cursor = context.getContentResolver().query(
                GSERVICES, null, null, new String[]{"android_id"}, null)) {
            if (cursor == null || !cursor.moveToFirst() || cursor.getColumnCount() < 2) {
                return null;
            }
            return cursor.getString(1);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean wellFormedAdvertisingId(String value) {
        if (value == null) return false;
        try {
            return value.equals(UUID.fromString(value).toString());
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static boolean validAdvertisingId(String value) {
        return wellFormedAdvertisingId(value) && !EMPTY_AD_ID.equals(value);
    }

    private static boolean validGsfAndroidId(String value) {
        if (value == null || !value.matches("[1-9][0-9]{0,18}")) return false;
        try {
            long parsed = Long.parseLong(value);
            return parsed > 0;
        } catch (NumberFormatException ignored) {
            return false;
        }
    }

    private static String sha256(String value) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.US_ASCII));
        StringBuilder result = new StringBuilder(64);
        for (byte item : digest) result.append(String.format("%02x", item & 0xff));
        return result.toString();
    }

    private static String errorCode(Map<String, Object> value, String fallback) {
        Object candidate = value == null ? null : value.get("error");
        return candidate instanceof String
                && ((String) candidate).matches("[a-z][a-z0-9_]{0,63}")
                ? (String) candidate : fallback;
    }

    private static Map<String, Object> success(
            String advertisingId, String gsfAndroidId, boolean offlineSeeded)
            throws Exception {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("schema", SCHEMA);
        result.put("advertisingIdSha256", sha256(advertisingId));
        result.put("gsfAndroidIdPresent", gsfAndroidId != null);
        result.put("gsfAndroidIdSha256", gsfAndroidId == null ? null : sha256(gsfAndroidId));
        result.put("offlineSeeded", offlineSeeded);
        return result;
    }

    private static Map<String, Object> failure(String code) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", false);
        result.put("schema", SCHEMA);
        result.put("error", code);
        return result;
    }

    private void disconnect() {
        BinderConnection stale;
        synchronized (lock) {
            generation++;
            if (advertisingBinder != null && activeConnection != null) {
                try {
                    advertisingBinder.unlinkToDeath(activeConnection, 0);
                } catch (Throwable ignored) {
                }
            }
            advertisingBinder = null;
            binding = false;
            stale = activeConnection;
            activeConnection = null;
            lock.notifyAll();
        }
        if (stale != null) stale.release();
    }

    @Override public void close() {
        synchronized (lock) {
            if (closed) return;
            closed = true;
        }
        healer.shutdownNow();
        disconnect();
    }
}
