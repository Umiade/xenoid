package dev.xenoid.daemon;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class OtaManager {
    static final String MANIFEST_SCHEMA = "dev.xenoid.ota-manifest/v1";
    static final String STATE_SCHEMA = "dev.xenoid.ota-state/v1";
    static final String DEFAULT_CHANNEL = "stable";
    static final int DEFAULT_RUNTIME_SCHEMA = 1;
    static final int MAX_RUNTIME_SCHEMA = 1000;
    static final int MAX_MANIFEST_BYTES = 256 * 1024;
    static final int MAX_STATE_BYTES = 64 * 1024;
    static final int MAX_PUBKEY_BYTES = 4096;
    static final long MAX_TARGET_BYTES = 256L * 1024L * 1024L;

    static final String DIR = "/data/local/tmp/xenoid-ota";
    static final String STATE = DIR + "/state.json";
    static final String STAGED_MANIFEST = DIR + "/manifest.json";
    static final String PUBKEY_FILE = DIR + "/pubkey.b64";

    private static final Pattern VERSION_RE = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
    private static final Pattern CHANNEL_RE = Pattern.compile("^[a-z0-9][a-z0-9._-]{0,31}$");
    private static final Pattern SHA256_RE = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern MODE_RE = Pattern.compile("^0[0-7]{3}$");
    private static final Pattern CREATED_AT_RE = Pattern.compile("^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})Z$");
    private static final Pattern DIGITS_RE = Pattern.compile("^[0-9]+$");

    private static final Set<String> TOP_LEVEL_KEYS = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            "schema", "version", "channel", "minRuntimeSchema", "createdAt", "targets", "apply", "ed25519Signature"
    )));
    private static final Set<String> REQUIRED_TOP_LEVEL_KEYS = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            "schema", "version", "channel", "minRuntimeSchema", "createdAt", "targets", "apply"
    )));
    private static final Set<String> TARGET_KEYS_WITH_REMOTE = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            "path", "remotePath", "sha256", "size", "mode"
    )));
    private static final Set<String> TARGET_KEYS_NO_REMOTE = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            "path", "sha256", "size", "mode"
    )));

    private static final Map<String, TargetSpec> TARGET_SPECS;
    static {
        Map<String, TargetSpec> specs = new LinkedHashMap<>();
        specs.put("daemon", new TargetSpec("daemon", "payload/xenoid-daemon.apk", null, "0644"));
        specs.put("rootd", new TargetSpec("rootd", "payload/xenoid-rootd-arm64", "/data/local/tmp/xenoid-rootd", "0755"));
        specs.put("shimArm64", new TargetSpec("shimArm64", "payload/libxenoid_shim-arm64.so", "/data/local/tmp/libxenoid_shim-arm64.so", "0644"));
        specs.put("input", new TargetSpec("input", "payload/xenoid-input", "/data/local/tmp/xenoid-input", "0755"));
        specs.put("hide", new TargetSpec("hide", "payload/xenoid-hide-helper", "/data/local/tmp/xenoid-hide-helper", "0755"));
        specs.put("profile", new TargetSpec("profile", "payload/xenoid-profile-helper", "/data/local/tmp/xenoid-profile-helper", "0755"));
        specs.put("netctl", new TargetSpec("netctl", "payload/xenoid-netctl", "/data/local/tmp/xenoid-netctl", "0755"));
        TARGET_SPECS = Collections.unmodifiableMap(specs);
    }

    interface CommandExecutor {
        Map<String, Object> exec(String command);
    }

    static final class TargetSpec {
        final String name;
        final String payloadPath;
        final String remotePath;
        final String mode;

        TargetSpec(String name, String payloadPath, String remotePath, String mode) {
            this.name = name;
            this.payloadPath = payloadPath;
            this.remotePath = remotePath;
            this.mode = mode;
        }
    }

    static final class ManifestVerification {
        private final boolean ok;
        private final String error;
        private final String version;
        private final String channel;
        private final int minRuntimeSchema;
        private final String createdAt;
        private final List<String> applyOrder;
        private final Map<String, Map<String, Object>> targets;
        private final boolean signaturePresent;
        private final boolean signatureVerified;
        private final String canonicalJson;
        private final String manifestSha256;

        private ManifestVerification(
                boolean ok,
                String error,
                String version,
                String channel,
                int minRuntimeSchema,
                String createdAt,
                List<String> applyOrder,
                Map<String, Map<String, Object>> targets,
                boolean signaturePresent,
                boolean signatureVerified,
                String canonicalJson,
                String manifestSha256) {
            this.ok = ok;
            this.error = error;
            this.version = version;
            this.channel = channel;
            this.minRuntimeSchema = minRuntimeSchema;
            this.createdAt = createdAt;
            this.applyOrder = applyOrder;
            this.targets = targets;
            this.signaturePresent = signaturePresent;
            this.signatureVerified = signatureVerified;
            this.canonicalJson = canonicalJson;
            this.manifestSha256 = manifestSha256;
        }

        static ManifestVerification fail(String error) {
            return new ManifestVerification(
                    false, error, null, null, 0, null,
                    Collections.emptyList(), Collections.emptyMap(),
                    false, false, null, null);
        }

        boolean ok() { return ok; }
        String error() { return error; }
        String version() { return version; }
        String channel() { return channel; }
        int minRuntimeSchema() { return minRuntimeSchema; }
        String createdAt() { return createdAt; }
        List<String> applyOrder() { return applyOrder; }
        Map<String, Map<String, Object>> targets() { return targets; }
        boolean signaturePresent() { return signaturePresent; }
        boolean signatureVerified() { return signatureVerified; }
        String canonicalJson() { return canonicalJson; }
        String manifestSha256() { return manifestSha256; }

        Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", ok);
            if (!ok) {
                out.put("error", error);
                return out;
            }
            out.put("schema", MANIFEST_SCHEMA);
            out.put("version", version);
            out.put("channel", channel);
            out.put("minRuntimeSchema", minRuntimeSchema);
            out.put("createdAt", createdAt);
            out.put("apply", applyOrder);
            out.put("targets", targets);
            out.put("signaturePresent", signaturePresent);
            out.put("signatureVerified", signatureVerified);
            out.put("manifestSha256", manifestSha256);
            return out;
        }
    }

    static Map<String, Object> check() {
        return check(currentVersionName(), RootHelper::exec, DEFAULT_RUNTIME_SCHEMA, null);
    }

    static Map<String, Object> check(
            String currentVersion,
            CommandExecutor executor,
            int currentRuntimeSchema,
            byte[] ed25519PubKey) {
        String resolvedCurrent = (currentVersion == null || currentVersion.trim().isEmpty())
                ? currentVersionName() : currentVersion;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("schema", STATE_SCHEMA);
        out.put("current", resolvedCurrent);
        out.put("runtimeSchema", currentRuntimeSchema);
        out.put("statePath", STATE);
        out.put("stagedManifestPath", STAGED_MANIFEST);

        FileReadResult stateRead = readFileBounded(executor, STATE, MAX_STATE_BYTES);
        Map<String, Object> parsedState = null;
        String channel = DEFAULT_CHANNEL;
        String stateError = null;
        if (stateRead.failed) {
            stateError = "ota_state_unreadable";
        } else if (stateRead.present) {
            try {
                parsedState = parsePersistedState(stateRead.content);
                Object ch = parsedState.get("channel");
                if (ch instanceof String && CHANNEL_RE.matcher((String) ch).matches()) {
                    channel = (String) ch;
                }
            } catch (IllegalArgumentException ignored) {
                stateError = "ota_state_invalid";
            }
        }
        out.put("channel", channel);
        out.put("state", parsedState);
        if (stateError != null) {
            out.put("stateError", stateError);
        }

        byte[] effectivePubKey = ed25519PubKey;
        String pubKeyError = null;
        if (effectivePubKey == null) {
            FileReadResult keyRead = readFileBounded(executor, PUBKEY_FILE, MAX_PUBKEY_BYTES);
            if (keyRead.failed) {
                pubKeyError = "ota_pubkey_unreadable";
            } else if (keyRead.present) {
                try {
                    effectivePubKey = parseEd25519PublicKey(keyRead.content);
                } catch (IllegalArgumentException ignored) {
                    pubKeyError = "ota_pubkey_invalid";
                }
            }
        }

        boolean updateAvailable = false;
        FileReadResult manifestRead = readFileBounded(executor, STAGED_MANIFEST, MAX_MANIFEST_BYTES);
        if (manifestRead.failed) {
            out.put("stagedManifestPresent", true);
            out.put("stagedManifestValid", false);
            out.put("stagedManifestError", "ota_manifest_unreadable");
        } else if (manifestRead.present) {
            out.put("stagedManifestPresent", true);
            if (pubKeyError != null) {
                out.put("stagedManifestValid", false);
                out.put("stagedManifestError", pubKeyError);
            } else {
                ManifestVerification verification = verifyManifest(
                        manifestRead.content,
                        effectivePubKey,
                        effectivePubKey != null,
                        currentRuntimeSchema);
                out.put("stagedManifestValid", verification.ok());
                if (verification.ok()) {
                    out.put("targetVersion", verification.version());
                    out.put("stagedChannel", verification.channel());
                    out.put("stagedManifestSha256", verification.manifestSha256());
                    out.put("signaturePresent", verification.signaturePresent());
                    out.put("signatureVerified", verification.signatureVerified());
                    updateAvailable = isUpdateAvailable(resolvedCurrent, verification.version());
                } else {
                    out.put("stagedManifestError", verification.error());
                }
            }
        } else {
            out.put("stagedManifestPresent", false);
            if (parsedState != null) {
                Object recordedVersion = parsedState.get("manifestVersion");
                if (recordedVersion instanceof String && VERSION_RE.matcher((String) recordedVersion).matches()) {
                    updateAvailable = isUpdateAvailable(resolvedCurrent, (String) recordedVersion);
                }
            }
        }
        out.put("updateAvailable", updateAvailable);
        return out;
    }

    static Map<String, Object> apply(String channel) {
        return apply(channel, currentVersionName(), RootHelper::exec, DEFAULT_RUNTIME_SCHEMA, null);
    }

    static Map<String, Object> apply(
            String channel,
            String currentVersion,
            CommandExecutor executor,
            int currentRuntimeSchema,
            byte[] ed25519PubKey) {
        if (channel == null || !CHANNEL_RE.matcher(channel).matches()) {
            throw new JsonRequest.InvalidRequest();
        }
        String resolvedCurrent = (currentVersion == null || currentVersion.trim().isEmpty())
                ? currentVersionName() : currentVersion;

        byte[] effectivePubKey = ed25519PubKey;
        if (effectivePubKey == null) {
            FileReadResult keyRead = readFileBounded(executor, PUBKEY_FILE, MAX_PUBKEY_BYTES);
            if (keyRead.failed) {
                return failure(channel, resolvedCurrent, "ota_pubkey_unreadable");
            }
            if (keyRead.present) {
                try {
                    effectivePubKey = parseEd25519PublicKey(keyRead.content);
                } catch (IllegalArgumentException ignored) {
                    return failure(channel, resolvedCurrent, "ota_pubkey_invalid");
                }
            }
        }

        ManifestVerification stagedManifest = null;
        FileReadResult manifestRead = readFileBounded(executor, STAGED_MANIFEST, MAX_MANIFEST_BYTES);
        if (manifestRead.failed) {
            return failure(channel, resolvedCurrent, "ota_manifest_unreadable");
        }
        if (manifestRead.present) {
            stagedManifest = verifyManifest(
                    manifestRead.content,
                    effectivePubKey,
                    effectivePubKey != null,
                    currentRuntimeSchema);
            if (!stagedManifest.ok()) {
                return failure(channel, resolvedCurrent, stagedManifest.error());
            }
        }

        Map<String, Object> state = new TreeMap<>();
        state.put("appliedAt", formatUtcNow());
        state.put("channel", channel);
        state.put("runtimeSchema", currentRuntimeSchema);
        state.put("schema", STATE_SCHEMA);
        state.put("version", resolvedCurrent);
        if (stagedManifest != null && channel.equals(stagedManifest.channel())) {
            state.put("manifestSha256", stagedManifest.manifestSha256());
            state.put("manifestVersion", stagedManifest.version());
            state.put("signatureVerified", stagedManifest.signatureVerified());
        }
        String canonicalState = canonicalJson(state);

        List<Object> actions = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        boolean staged = writeStateAtomic(executor, canonicalState, actions, failures);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", staged && failures.isEmpty());
        out.put("schema", STATE_SCHEMA);
        out.put("version", resolvedCurrent);
        out.put("channel", channel);
        out.put("staged", staged);
        out.put("statePath", STATE);
        out.put("actions", actions);
        out.put("failures", failures);
        if (stagedManifest != null && channel.equals(stagedManifest.channel())) {
            out.put("manifestSha256", stagedManifest.manifestSha256());
            out.put("manifestVersion", stagedManifest.version());
            out.put("signatureVerified", stagedManifest.signatureVerified());
        }
        if (!staged || !failures.isEmpty()) {
            out.put("error", "ota_apply_failed");
        }
        return out;
    }

    static ManifestVerification verifyManifest(String rawJson, byte[] ed25519PubKey) {
        boolean requireSig = ed25519PubKey != null;
        return verifyManifest(rawJson, ed25519PubKey, requireSig, DEFAULT_RUNTIME_SCHEMA);
    }

    static ManifestVerification verifyManifest(
            String rawJson,
            byte[] ed25519PubKey,
            boolean requireSignature,
            int currentRuntimeSchema) {
        if (rawJson == null || rawJson.trim().isEmpty()) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        byte[] rawBytes = rawJson.getBytes(StandardCharsets.UTF_8);
        if (rawBytes.length > MAX_MANIFEST_BYTES) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        Map<String, Object> parsed;
        try {
            parsed = JsonRequest.parseObject(rawJson, false);
        } catch (JsonRequest.InvalidRequest ignored) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }

        for (String key : parsed.keySet()) {
            if (!TOP_LEVEL_KEYS.contains(key)) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
        }
        for (String required : REQUIRED_TOP_LEVEL_KEYS) {
            if (!parsed.containsKey(required)) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
        }

        if (!MANIFEST_SCHEMA.equals(parsed.get("schema"))) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        String version = asString(parsed.get("version"));
        if (version == null || !VERSION_RE.matcher(version).matches()) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        String channel = asString(parsed.get("channel"));
        if (channel == null || !CHANNEL_RE.matcher(channel).matches()) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        Long minRuntimeObj = asStrictLong(parsed.get("minRuntimeSchema"));
        if (minRuntimeObj == null || minRuntimeObj < 1L || minRuntimeObj > MAX_RUNTIME_SCHEMA) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        int minRuntimeSchema = minRuntimeObj.intValue();
        String createdAt = asString(parsed.get("createdAt"));
        if (createdAt == null || !isValidCreatedAt(createdAt)) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }

        Object rawTargetsObj = parsed.get("targets");
        if (!(rawTargetsObj instanceof Map)) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> rawTargets = (Map<String, Object>) rawTargetsObj;
        if (rawTargets.isEmpty()) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }

        Map<String, Map<String, Object>> normalizedTargets = new TreeMap<>();
        for (Map.Entry<String, Object> entry : rawTargets.entrySet()) {
            String targetName = entry.getKey();
            TargetSpec spec = TARGET_SPECS.get(targetName);
            if (spec == null || !(entry.getValue() instanceof Map)) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> rawTarget = (Map<String, Object>) entry.getValue();
            Set<String> expectedKeys = spec.remotePath == null ? TARGET_KEYS_NO_REMOTE : TARGET_KEYS_WITH_REMOTE;
            if (!rawTarget.keySet().equals(expectedKeys)) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            if (!spec.payloadPath.equals(rawTarget.get("path"))) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            if (spec.remotePath != null && !spec.remotePath.equals(rawTarget.get("remotePath"))) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            String sha256 = asString(rawTarget.get("sha256"));
            if (sha256 == null || !SHA256_RE.matcher(sha256).matches()) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            Long size = asStrictLong(rawTarget.get("size"));
            if (size == null || size < 0L || size > MAX_TARGET_BYTES) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            String mode = asString(rawTarget.get("mode"));
            if (mode == null || !MODE_RE.matcher(mode).matches() || !spec.mode.equals(mode)) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            Map<String, Object> normalizedTarget = new TreeMap<>();
            normalizedTarget.put("mode", mode);
            normalizedTarget.put("path", spec.payloadPath);
            if (spec.remotePath != null) {
                normalizedTarget.put("remotePath", spec.remotePath);
            }
            normalizedTarget.put("sha256", sha256);
            normalizedTarget.put("size", size);
            normalizedTargets.put(targetName, Collections.unmodifiableMap(normalizedTarget));
        }

        Object rawApplyObj = parsed.get("apply");
        if (!(rawApplyObj instanceof List)) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        @SuppressWarnings("unchecked")
        List<Object> rawApply = (List<Object>) rawApplyObj;
        if (rawApply.isEmpty()) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }
        List<String> applyOrder = new ArrayList<>(rawApply.size());
        Set<String> applySet = new LinkedHashSet<>();
        for (Object item : rawApply) {
            String name = asString(item);
            if (name == null || !applySet.add(name)) {
                return ManifestVerification.fail("ota_manifest_invalid");
            }
            applyOrder.add(name);
        }
        if (!applySet.equals(normalizedTargets.keySet())) {
            return ManifestVerification.fail("ota_manifest_invalid");
        }

        if (currentRuntimeSchema < 1 || minRuntimeSchema > currentRuntimeSchema) {
            return ManifestVerification.fail("ota_runtime_schema_incompatible");
        }

        Map<String, Object> unsignedManifest = new TreeMap<>();
        unsignedManifest.put("apply", applyOrder);
        unsignedManifest.put("channel", channel);
        unsignedManifest.put("createdAt", createdAt);
        unsignedManifest.put("minRuntimeSchema", (long) minRuntimeSchema);
        unsignedManifest.put("schema", MANIFEST_SCHEMA);
        unsignedManifest.put("targets", normalizedTargets);
        unsignedManifest.put("version", version);

        String signingPayload = canonicalJson(unsignedManifest);
        boolean signaturePresent = parsed.containsKey("ed25519Signature");
        byte[] decodedSignature = null;
        String signatureB64 = null;
        if (signaturePresent) {
            signatureB64 = asString(parsed.get("ed25519Signature"));
            decodedSignature = decodeSignatureBase64(signatureB64);
            if (decodedSignature == null) {
                return ManifestVerification.fail("ota_signature_invalid");
            }
        }

        byte[] normalizedPubKey = null;
        if (ed25519PubKey != null) {
            normalizedPubKey = Ed25519.normalizePublicKey(ed25519PubKey);
            if (normalizedPubKey == null) {
                return ManifestVerification.fail("ota_pubkey_invalid");
            }
        }

        boolean signatureVerified = false;
        if (normalizedPubKey != null || requireSignature) {
            if (!signaturePresent) {
                return ManifestVerification.fail("ota_signature_required");
            }
            if (normalizedPubKey == null) {
                return ManifestVerification.fail("ota_pubkey_invalid");
            }
            if (!Ed25519.verify(
                    normalizedPubKey,
                    signingPayload.getBytes(StandardCharsets.UTF_8),
                    decodedSignature)) {
                return ManifestVerification.fail("ota_signature_invalid");
            }
            signatureVerified = true;
        }

        Map<String, Object> fullManifest = new TreeMap<>(unsignedManifest);
        if (signaturePresent) {
            fullManifest.put("ed25519Signature", signatureB64);
        }
        String canonical = canonicalJson(fullManifest);
        String digest = sha256Hex((canonical + "\n").getBytes(StandardCharsets.UTF_8));

        return new ManifestVerification(
                true,
                null,
                version,
                channel,
                minRuntimeSchema,
                createdAt,
                Collections.unmodifiableList(applyOrder),
                Collections.unmodifiableMap(normalizedTargets),
                signaturePresent,
                signatureVerified,
                canonical,
                digest);
    }

    static int compareVersions(String left, String right) {
        if (left == null && right == null) return 0;
        if (left == null) return -1;
        if (right == null) return 1;
        if (left.equals(right)) return 0;

        int leftDash = left.indexOf('-');
        String leftCore = leftDash >= 0 ? left.substring(0, leftDash) : left;
        String leftPre = leftDash >= 0 ? left.substring(leftDash + 1) : "";

        int rightDash = right.indexOf('-');
        String rightCore = rightDash >= 0 ? right.substring(0, rightDash) : right;
        String rightPre = rightDash >= 0 ? right.substring(rightDash + 1) : "";

        String[] leftParts = leftCore.split("\\.", -1);
        String[] rightParts = rightCore.split("\\.", -1);
        boolean bothNumeric = allNumeric(leftParts) && allNumeric(rightParts);
        int coreLen = bothNumeric
                ? Math.max(leftParts.length, rightParts.length)
                : Math.min(leftParts.length, rightParts.length);

        for (int i = 0; i < coreLen; i++) {
            String lSeg = i < leftParts.length ? leftParts[i] : "0";
            String rSeg = i < rightParts.length ? rightParts[i] : "0";
            int cmp = compareVersionSegment(lSeg, rSeg);
            if (cmp != 0) return cmp;
        }
        if (!bothNumeric && leftParts.length != rightParts.length) {
            return Integer.compare(leftParts.length, rightParts.length);
        }

        if (leftPre.isEmpty() && rightPre.isEmpty()) return 0;
        if (leftPre.isEmpty()) return 1;
        if (rightPre.isEmpty()) return -1;

        String[] leftPreParts = leftPre.split("\\.", -1);
        String[] rightPreParts = rightPre.split("\\.", -1);
        int preLen = Math.min(leftPreParts.length, rightPreParts.length);
        for (int i = 0; i < preLen; i++) {
            int cmp = compareVersionSegment(leftPreParts[i], rightPreParts[i]);
            if (cmp != 0) return cmp;
        }
        return Integer.compare(leftPreParts.length, rightPreParts.length);
    }

    static boolean isUpdateAvailable(String currentVersion, String candidateVersion) {
        return compareVersions(currentVersion, candidateVersion) < 0;
    }

    static byte[] parseEd25519PublicKey(String raw) {
        if (raw == null) throw new IllegalArgumentException("ota_pubkey_invalid");
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("ota_pubkey_invalid");
        String[] rawLines = trimmed.split("\\r?\\n");
        List<String> lines = new ArrayList<>();
        for (String line : rawLines) {
            String cleaned = line.trim();
            if (!cleaned.isEmpty()) lines.add(cleaned);
        }
        StringBuilder body = new StringBuilder();
        if (!lines.isEmpty() && lines.get(0).startsWith("-----BEGIN ")) {
            if (lines.size() < 3 || !lines.get(lines.size() - 1).startsWith("-----END ")) {
                throw new IllegalArgumentException("ota_pubkey_invalid");
            }
            for (int i = 1; i < lines.size() - 1; i++) {
                body.append(lines.get(i));
            }
        } else {
            for (String line : lines) {
                body.append(line);
            }
        }
        String encoded = body.toString();
        if (encoded.isEmpty()) throw new IllegalArgumentException("ota_pubkey_invalid");
        int mod = encoded.length() % 4;
        if (mod != 0) {
            for (int i = 0; i < 4 - mod; i++) encoded += "=";
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException exc) {
            throw new IllegalArgumentException("ota_pubkey_invalid", exc);
        }
        byte[] normalized = Ed25519.normalizePublicKey(decoded);
        if (normalized == null) throw new IllegalArgumentException("ota_pubkey_invalid");
        return normalized;
    }

    static boolean verifyEd25519(byte[] publicKey, byte[] message, byte[] signature) {
        return Ed25519.verify(publicKey, message, signature);
    }

    static String canonicalJson(Object value) {
        StringBuilder sb = new StringBuilder();
        appendCanonicalJson(sb, value);
        return sb.toString();
    }

    private static void appendCanonicalJson(StringBuilder sb, Object value) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof Boolean || value instanceof Number) {
            sb.append(value.toString());
        } else if (value instanceof String) {
            appendJsonString(sb, (String) value);
        } else if (value instanceof Map) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                sorted.put(String.valueOf(entry.getKey()), entry.getValue());
            }
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> entry : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                appendJsonString(sb, entry.getKey());
                sb.append(':');
                appendCanonicalJson(sb, entry.getValue());
            }
            sb.append('}');
        } else if (value instanceof Iterable) {
            sb.append('[');
            boolean first = true;
            for (Object item : (Iterable<?>) value) {
                if (!first) sb.append(',');
                first = false;
                appendCanonicalJson(sb, item);
            }
            sb.append(']');
        } else {
            appendJsonString(sb, String.valueOf(value));
        }
    }

    private static void appendJsonString(StringBuilder sb, String text) {
        sb.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || c >= 0x7f) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        sb.append('"');
    }

    private static String currentVersionName() {
        return BuildConfig.VERSION_NAME;
    }

    private static String formatUtcNow() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date());
    }

    private static Map<String, Object> failure(String channel, String currentVersion, String error) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", false);
        out.put("schema", STATE_SCHEMA);
        out.put("version", currentVersion);
        out.put("channel", channel);
        out.put("staged", false);
        out.put("statePath", STATE);
        out.put("error", error);
        return out;
    }

    private static Map<String, Object> parsePersistedState(String raw) {
        Map<String, Object> parsed = JsonRequest.parseObject(raw, false);
        Map<String, Object> out = new LinkedHashMap<>();
        for (String key : Arrays.asList(
                "schema", "version", "channel", "appliedAt",
                "runtimeSchema", "manifestVersion", "manifestSha256", "signatureVerified")) {
            if (parsed.containsKey(key)) {
                out.put(key, parsed.get(key));
            }
        }
        return out;
    }

    private static final class FileReadResult {
        final boolean failed;
        final boolean present;
        final String content;

        FileReadResult(boolean failed, boolean present, String content) {
            this.failed = failed;
            this.present = present;
            this.content = content;
        }
    }

    private static FileReadResult readFileBounded(CommandExecutor executor, String path, int maxBytes) {
        String quoted = RootHelper.shellQuote(path);
        String command = "set -eu; if [ -L " + quoted + " ]; then exit 2; fi; "
                + "if [ ! -e " + quoted + " ]; then printf 'ABSENT\\n'; exit 0; fi; "
                + "test -f " + quoted + "; "
                + "size=$(wc -c < " + quoted + " | tr -d '[:space:]'); "
                + "test \"$size\" -le " + maxBytes + "; "
                + "printf 'PRESENT\\n'; cat " + quoted;
        Map<String, Object> result = executor.exec(command);
        if (!actionOk(result)) {
            return new FileReadResult(true, false, null);
        }
        String stdout = result.get("stdout") instanceof String ? (String) result.get("stdout") : "";
        if (stdout.equals("ABSENT\n") || stdout.equals("ABSENT")) {
            return new FileReadResult(false, false, null);
        }
        if (stdout.startsWith("PRESENT\n")) {
            return new FileReadResult(false, true, stdout.substring("PRESENT\n".length()));
        }
        return new FileReadResult(true, false, null);
    }

    private static boolean writeStateAtomic(
            CommandExecutor executor,
            String canonicalState,
            List<Object> actions,
            List<String> failures) {
        String staging = DIR + "/.state-" + UUID.randomUUID().toString().replace("-", "") + ".tmp";
        String dirQ = RootHelper.shellQuote(DIR);
        String stagingQ = RootHelper.shellQuote(staging);
        String stateQ = RootHelper.shellQuote(STATE);
        String encoded = Base64.getEncoder().encodeToString((canonicalState + "\n").getBytes(StandardCharsets.UTF_8));

        addAction(executor, actions, failures, "state-prepare",
                "set -eu; test ! -L " + dirQ + "; mkdir -p " + dirQ
                        + "; chown 0:0 " + dirQ + "; chmod 755 " + dirQ
                        + "; umask 077; set -C; : > " + stagingQ,
                true);
        if (!failures.isEmpty()) return false;

        boolean published = false;
        try {
            for (int offset = 0; offset < encoded.length(); offset += 2048) {
                String chunk = encoded.substring(offset, Math.min(offset + 2048, encoded.length()));
                addAction(executor, actions, failures, "state-write",
                        "set -eu; set -o pipefail; printf %s " + RootHelper.shellQuote(chunk)
                                + " | base64 -d >> " + stagingQ,
                        true);
                if (!failures.isEmpty()) return false;
            }
            addAction(executor, actions, failures, "state-publish",
                    "set -eu; test ! -L " + stagingQ + "; test -f " + stagingQ
                            + "; test ! -L " + stateQ + "; chmod 644 " + stagingQ
                            + "; mv -f " + stagingQ + " " + stateQ,
                    true);
            published = failures.isEmpty();
            return published;
        } finally {
            if (!published) {
                addAction(executor, actions, failures, "state-cleanup",
                        "rm -f -- " + stagingQ,
                        false);
            }
        }
    }

    private static void addAction(
            CommandExecutor executor,
            List<Object> actions,
            List<String> failures,
            String name,
            String command,
            boolean required) {
        Map<String, Object> result = executor.exec(command);
        boolean ok = actionOk(result);
        Map<String, Object> redacted = new LinkedHashMap<>();
        redacted.put("name", name);
        redacted.put("ok", ok);
        redacted.put("required", required);
        if (!ok) {
            redacted.put("error", "ota_action_failed");
            if (required) failures.add(name);
        }
        actions.add(redacted);
    }

    private static boolean actionOk(Map<String, Object> result) {
        return result != null && Boolean.TRUE.equals(result.get("ok"));
    }

    private static String asString(Object value) {
        return value instanceof String ? (String) value : null;
    }

    private static Long asStrictLong(Object value) {
        if (value instanceof Long) return (Long) value;
        if (value instanceof Integer) return ((Integer) value).longValue();
        return null;
    }

    private static boolean isValidCreatedAt(String value) {
        Matcher matcher = CREATED_AT_RE.matcher(value);
        if (!matcher.matches()) return false;
        int year = Integer.parseInt(matcher.group(1));
        int month = Integer.parseInt(matcher.group(2));
        int day = Integer.parseInt(matcher.group(3));
        int hour = Integer.parseInt(matcher.group(4));
        int minute = Integer.parseInt(matcher.group(5));
        int second = Integer.parseInt(matcher.group(6));
        if (year < 1970 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
            return false;
        }
        int[] daysInMonth = {31, isLeapYear(year) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        return day >= 1 && day <= daysInMonth[month - 1];
    }

    private static boolean isLeapYear(int year) {
        return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    }

    private static byte[] decodeSignatureBase64(String raw) {
        if (raw == null || raw.isEmpty() || !raw.trim().equals(raw)) return null;
        try {
            byte[] decoded = Base64.getDecoder().decode(raw);
            return decoded.length == 64 ? decoded : null;
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static boolean allNumeric(String[] parts) {
        for (String part : parts) {
            if (!DIGITS_RE.matcher(part).matches()) return false;
        }
        return true;
    }

    private static int compareVersionSegment(String left, String right) {
        boolean leftNum = DIGITS_RE.matcher(left).matches();
        boolean rightNum = DIGITS_RE.matcher(right).matches();
        if (leftNum && rightNum) {
            return new BigInteger(left).compareTo(new BigInteger(right));
        }
        if (leftNum != rightNum) {
            return leftNum ? -1 : 1;
        }
        return left.compareTo(right);
    }

    private static String sha256Hex(byte[] input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(String.format(Locale.US, "%02x", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException exc) {
            throw new IllegalStateException("SHA-256 unavailable", exc);
        }
    }

    /**
     * Pure-Java RFC 8032 Ed25519 verifier (BigInteger + SHA-512).
     * Compatible with Android API 28+ and standard JVMs with zero native/provider quirks.
     */
    static final class Ed25519 {
        private static final byte[] SPKI_PREFIX = new byte[] {
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
        };
        private static final BigInteger TWO = BigInteger.valueOf(2);
        private static final BigInteger FOUR = BigInteger.valueOf(4);
        private static final BigInteger FIVE = BigInteger.valueOf(5);
        private static final BigInteger EIGHT = BigInteger.valueOf(8);
        private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
        private static final BigInteger L = BigInteger.ONE.shiftLeft(252)
                .add(new BigInteger("27742317777372353535851937790883648493"));
        private static final BigInteger P_MINUS_2 = P.subtract(TWO);
        private static final BigInteger P_MINUS_5_DIV_8 = P.subtract(FIVE).divide(EIGHT);
        private static final BigInteger D = BigInteger.valueOf(-121665)
                .multiply(BigInteger.valueOf(121666).modPow(P_MINUS_2, P))
                .mod(P);
        private static final BigInteger D2 = D.multiply(TWO).mod(P);
        private static final BigInteger SQRT_M1 = TWO.modPow(P.subtract(BigInteger.ONE).divide(FOUR), P);
        private static final Point NEUTRAL = new Point(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO);
        private static final Point BASE;
        static {
            BigInteger by = FOUR.multiply(FIVE.modPow(P_MINUS_2, P)).mod(P);
            BigInteger by2 = by.multiply(by).mod(P);
            BigInteger bx2 = by2.subtract(BigInteger.ONE)
                    .multiply(D.multiply(by2).add(BigInteger.ONE).modPow(P_MINUS_2, P))
                    .mod(P);
            BigInteger bx = bx2.modPow(P.add(BigInteger.valueOf(3)).divide(EIGHT), P);
            if (!bx.multiply(bx).subtract(bx2).mod(P).equals(BigInteger.ZERO)) {
                bx = bx.multiply(SQRT_M1).mod(P);
            }
            if (bx.testBit(0)) {
                bx = P.subtract(bx);
            }
            BASE = new Point(bx, by, BigInteger.ONE, bx.multiply(by).mod(P));
        }

        private static final class Point {
            final BigInteger x;
            final BigInteger y;
            final BigInteger z;
            final BigInteger t;

            Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t) {
                this.x = x;
                this.y = y;
                this.z = z;
                this.t = t;
            }
        }

        static byte[] normalizePublicKey(byte[] key) {
            if (key == null) return null;
            byte[] raw;
            if (key.length == 44 && startsWith(key, SPKI_PREFIX)) {
                raw = Arrays.copyOfRange(key, 12, 44);
            } else if (key.length == 32) {
                raw = Arrays.copyOf(key, 32);
            } else {
                return null;
            }
            Point point = decodePoint(raw);
            if (point == null || pointEqual(scalarMult(EIGHT, point), NEUTRAL)) {
                return null;
            }
            return raw;
        }

        static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
            if (publicKey == null || message == null || signature == null || signature.length != 64) {
                return false;
            }
            byte[] pub = normalizePublicKey(publicKey);
            if (pub == null) return false;
            Point pointA = decodePoint(pub);
            if (pointA == null) return false;

            byte[] rBytes = Arrays.copyOfRange(signature, 0, 32);
            byte[] sBytes = Arrays.copyOfRange(signature, 32, 64);
            Point pointR = decodePoint(rBytes);
            if (pointR == null) return false;

            BigInteger s = decodeLittleEndian(sBytes);
            if (s.compareTo(L) >= 0) return false;

            byte[] hDigest;
            try {
                MessageDigest sha512 = MessageDigest.getInstance("SHA-512");
                sha512.update(rBytes);
                sha512.update(pub);
                sha512.update(message);
                hDigest = sha512.digest();
            } catch (NoSuchAlgorithmException exc) {
                throw new IllegalStateException("SHA-512 unavailable", exc);
            }
            BigInteger k = decodeLittleEndian(hDigest).mod(L);
            Point lhs = scalarMult(s, BASE);
            Point rhs = pointAdd(pointR, scalarMult(k, pointA));
            return pointEqual(lhs, rhs);
        }

        private static boolean startsWith(byte[] data, byte[] prefix) {
            if (data.length < prefix.length) return false;
            for (int i = 0; i < prefix.length; i++) {
                if (data[i] != prefix[i]) return false;
            }
            return true;
        }

        private static BigInteger decodeLittleEndian(byte[] bytes) {
            byte[] reversed = new byte[bytes.length];
            for (int i = 0; i < bytes.length; i++) {
                reversed[bytes.length - 1 - i] = bytes[i];
            }
            return new BigInteger(1, reversed);
        }

        private static Point decodePoint(byte[] encoded) {
            if (encoded == null || encoded.length != 32) return null;
            boolean sign = (encoded[31] & 0x80) != 0;
            byte[] reversed = new byte[32];
            for (int i = 0; i < 31; i++) {
                reversed[31 - i] = encoded[i];
            }
            reversed[0] = (byte) (encoded[31] & 0x7f);
            BigInteger y = new BigInteger(1, reversed);
            if (y.compareTo(P) >= 0) return null;

            BigInteger y2 = y.multiply(y).mod(P);
            BigInteger u = y2.subtract(BigInteger.ONE).mod(P);
            BigInteger v = D.multiply(y2).add(BigInteger.ONE).mod(P);
            BigInteger v3 = v.multiply(v).mod(P).multiply(v).mod(P);
            BigInteger v7 = v3.multiply(v3).mod(P).multiply(v).mod(P);
            BigInteger x = u.multiply(v3).mod(P)
                    .multiply(u.multiply(v7).mod(P).modPow(P_MINUS_5_DIV_8, P))
                    .mod(P);
            BigInteger vx2 = v.multiply(x).mod(P).multiply(x).mod(P);
            if (!vx2.equals(u)) {
                if (vx2.equals(u.negate().mod(P))) {
                    x = x.multiply(SQRT_M1).mod(P);
                } else {
                    return null;
                }
            }
            if (x.equals(BigInteger.ZERO) && sign) {
                return null;
            }
            if (x.testBit(0) != sign) {
                x = P.subtract(x);
            }
            return new Point(x, y, BigInteger.ONE, x.multiply(y).mod(P));
        }

        private static Point pointAdd(Point p1, Point p2) {
            BigInteger a = p1.y.subtract(p1.x).multiply(p2.y.subtract(p2.x)).mod(P);
            BigInteger b = p1.y.add(p1.x).multiply(p2.y.add(p2.x)).mod(P);
            BigInteger c = p1.t.multiply(D2).mod(P).multiply(p2.t).mod(P);
            BigInteger d = p1.z.multiply(TWO).multiply(p2.z).mod(P);
            BigInteger e = b.subtract(a).mod(P);
            BigInteger f = d.subtract(c).mod(P);
            BigInteger g = d.add(c).mod(P);
            BigInteger h = b.add(a).mod(P);
            return new Point(
                    e.multiply(f).mod(P),
                    g.multiply(h).mod(P),
                    f.multiply(g).mod(P),
                    e.multiply(h).mod(P));
        }

        private static Point scalarMult(BigInteger scalar, Point point) {
            Point acc = NEUTRAL;
            Point addend = point;
            for (int bit = 0; bit < scalar.bitLength(); bit++) {
                if (scalar.testBit(bit)) {
                    acc = pointAdd(acc, addend);
                }
                addend = pointAdd(addend, addend);
            }
            return acc;
        }

        private static boolean pointEqual(Point p1, Point p2) {
            BigInteger dx = p1.x.multiply(p2.z).subtract(p2.x.multiply(p1.z)).mod(P);
            BigInteger dy = p1.y.multiply(p2.z).subtract(p2.y.multiply(p1.z)).mod(P);
            return dx.equals(BigInteger.ZERO) && dy.equals(BigInteger.ZERO);
        }
    }
}
