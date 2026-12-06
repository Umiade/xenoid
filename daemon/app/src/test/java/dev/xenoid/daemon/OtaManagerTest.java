package dev.xenoid.daemon;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.json.JSONObject;
import org.junit.Test;

public class OtaManagerTest {
    // RFC 8032 Section 7.1 public test vectors (public keys and signatures only).
    private static final String VEC1_PUB_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    private static final String VEC1_SIG_HEX = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    private static final String VEC2_PUB_HEX = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    private static final String VEC2_SIG_HEX = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
    private static final String VEC3_PUB_HEX = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
    private static final String VEC3_SIG_HEX = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            + "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a";

    // Cross-language manifest signed by Python xenoid.ota.sign_ota_manifest with RFC 8032 Vector 1 key.
    private static final String SIGNED_MANIFEST_JSON =
            "{\"apply\":[\"daemon\",\"input\"],"
                    + "\"channel\":\"stable\","
                    + "\"createdAt\":\"2026-12-06T00:00:00Z\","
                    + "\"ed25519Signature\":\"3Z9EexyAyjIbAtrkD0hzxx0GqKi7iOVM+0wZ5yc+X5wRCDpLVKyXXIVyQcTomoFI6cyE/RRDJLKl6kJt1thWAg==\","
                    + "\"minRuntimeSchema\":1,"
                    + "\"schema\":\"dev.xenoid.ota-manifest/v1\","
                    + "\"targets\":{"
                    + "\"daemon\":{\"mode\":\"0644\",\"path\":\"payload/xenoid-daemon.apk\","
                    + "\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1024},"
                    + "\"input\":{\"mode\":\"0755\",\"path\":\"payload/xenoid-input\","
                    + "\"remotePath\":\"/data/local/tmp/xenoid-input\","
                    + "\"sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":512}"
                    + "},"
                    + "\"version\":\"0.9.4\"}";

    private static final String UNSIGNED_MANIFEST_JSON =
            "{\"apply\":[\"daemon\",\"input\"],"
                    + "\"channel\":\"stable\","
                    + "\"createdAt\":\"2026-12-06T00:00:00Z\","
                    + "\"minRuntimeSchema\":1,"
                    + "\"schema\":\"dev.xenoid.ota-manifest/v1\","
                    + "\"targets\":{"
                    + "\"daemon\":{\"mode\":\"0644\",\"path\":\"payload/xenoid-daemon.apk\","
                    + "\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1024},"
                    + "\"input\":{\"mode\":\"0755\",\"path\":\"payload/xenoid-input\","
                    + "\"remotePath\":\"/data/local/tmp/xenoid-input\","
                    + "\"sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":512}"
                    + "},"
                    + "\"version\":\"0.9.4\"}";

    private static byte[] hex(String value) {
        int len = value.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) Integer.parseInt(value.substring(i, i + 2), 16);
        }
        return out;
    }

    private static Map<String, Object> okExec(String stdout) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        m.put("stdout", stdout);
        m.put("stderr", "");
        m.put("returncode", 0);
        return m;
    }

    private static Map<String, Object> failExec(String stderr) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", false);
        m.put("stdout", "");
        m.put("stderr", stderr);
        m.put("returncode", 1);
        return m;
    }

    @Test
    public void rfc8032Ed25519VectorsAndTampering() {
        byte[] pub1 = hex(VEC1_PUB_HEX);
        byte[] sig1 = hex(VEC1_SIG_HEX);
        assertTrue(OtaManager.verifyEd25519(pub1, new byte[0], sig1));
        assertTrue(OtaManager.verifyEd25519(hex(VEC2_PUB_HEX), hex("72"), hex(VEC2_SIG_HEX)));
        assertTrue(OtaManager.verifyEd25519(hex(VEC3_PUB_HEX), hex("af82"), hex(VEC3_SIG_HEX)));

        // Flipped bit in signature or message must fail.
        byte[] tamperedSig = sig1.clone();
        tamperedSig[63] ^= 0x01;
        assertFalse(OtaManager.verifyEd25519(pub1, new byte[0], tamperedSig));
        assertFalse(OtaManager.verifyEd25519(pub1, new byte[] {0x00}, sig1));

        // Small-order identity public key must be rejected.
        byte[] identityPub = new byte[32];
        identityPub[0] = 0x01;
        byte[] identitySig = new byte[64];
        identitySig[0] = 0x01;
        assertFalse(OtaManager.verifyEd25519(identityPub, "msg".getBytes(StandardCharsets.UTF_8), identitySig));

        // SPKI DER & PEM public key parsing must extract the exact 32-byte raw key.
        byte[] spkiPrefix = hex("302a300506032b6570032100");
        byte[] spkiDer = new byte[44];
        System.arraycopy(spkiPrefix, 0, spkiDer, 0, 12);
        System.arraycopy(pub1, 0, spkiDer, 12, 32);
        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getEncoder().encodeToString(spkiDer)
                + "\n-----END PUBLIC KEY-----\n";
        assertArrayEquals(pub1, OtaManager.parseEd25519PublicKey(pem));
        assertTrue(OtaManager.verifyEd25519(spkiDer, new byte[0], sig1));
    }

    @Test
    public void verifyManifestEnforcesSchemaSignatureAndRuntimeSchema() {
        byte[] pub1 = hex(VEC1_PUB_HEX);
        byte[] pub2 = hex(VEC2_PUB_HEX);

        // Cross-language signed manifest (generated by Python xenoid.ota) verifies cleanly in Java.
        OtaManager.ManifestVerification signedOk = OtaManager.verifyManifest(SIGNED_MANIFEST_JSON, pub1);
        assertTrue(signedOk.ok());
        assertEquals("0.9.4", signedOk.version());
        assertEquals("stable", signedOk.channel());
        assertEquals(1, signedOk.minRuntimeSchema());
        assertTrue(signedOk.signaturePresent());
        assertTrue(signedOk.signatureVerified());
        assertEquals(64, signedOk.manifestSha256().length());

        // Unsigned manifest succeeds when no public key is required.
        OtaManager.ManifestVerification unsignedOk = OtaManager.verifyManifest(UNSIGNED_MANIFEST_JSON, null);
        assertTrue(unsignedOk.ok());
        assertFalse(unsignedOk.signaturePresent());
        assertFalse(unsignedOk.signatureVerified());

        // Missing signature fails closed when public key is supplied.
        OtaManager.ManifestVerification missingSig = OtaManager.verifyManifest(UNSIGNED_MANIFEST_JSON, pub1);
        assertFalse(missingSig.ok());
        assertEquals("ota_signature_required", missingSig.error());

        // Wrong public key fails closed.
        OtaManager.ManifestVerification wrongKey = OtaManager.verifyManifest(SIGNED_MANIFEST_JSON, pub2);
        assertFalse(wrongKey.ok());
        assertEquals("ota_signature_invalid", wrongKey.error());

        // Tampered manifest field invalidates signature.
        String tamperedChannel = SIGNED_MANIFEST_JSON.replace("\"channel\":\"stable\"", "\"channel\":\"canary\"");
        OtaManager.ManifestVerification tampered = OtaManager.verifyManifest(tamperedChannel, pub1);
        assertFalse(tampered.ok());
        assertEquals("ota_signature_invalid", tampered.error());

        // Malformed public key fails closed.
        OtaManager.ManifestVerification badKey = OtaManager.verifyManifest(SIGNED_MANIFEST_JSON, new byte[16]);
        assertFalse(badKey.ok());
        assertEquals("ota_pubkey_invalid", badKey.error());

        // minRuntimeSchema > currentRuntimeSchema fails closed.
        String newerSchema = UNSIGNED_MANIFEST_JSON.replace("\"minRuntimeSchema\":1", "\"minRuntimeSchema\":2");
        OtaManager.ManifestVerification incompatible = OtaManager.verifyManifest(newerSchema, null, false, 1);
        assertFalse(incompatible.ok());
        assertEquals("ota_runtime_schema_incompatible", incompatible.error());
        assertTrue(OtaManager.verifyManifest(newerSchema, null, false, 2).ok());

        // Unauthorized remotePath fails closed.
        String evilRemote = UNSIGNED_MANIFEST_JSON.replace(
                "/data/local/tmp/xenoid-input", "/system/bin/sh");
        OtaManager.ManifestVerification badRemote = OtaManager.verifyManifest(evilRemote, null);
        assertFalse(badRemote.ok());
        assertEquals("ota_manifest_invalid", badRemote.error());

        // Unknown top-level key fails closed.
        String extraKey = UNSIGNED_MANIFEST_JSON.replace("\"version\":\"0.9.4\"}", "\"version\":\"0.9.4\",\"extra\":true}");
        assertEquals("ota_manifest_invalid", OtaManager.verifyManifest(extraKey, null).error());
    }

    @Test
    public void checkReportsBuildConfigVersionAndComparesStagedManifest() {
        byte[] pub1 = hex(VEC1_PUB_HEX);
        assertNotEquals("0.1.0", BuildConfig.VERSION_NAME);

        // Current daemon is 0.9.3; staged manifest is signed 0.9.4 -> updateAvailable=true.
        OtaManager.CommandExecutor upgradeExec = cmd -> {
            if (cmd.contains(OtaManager.STATE)) {
                return okExec("PRESENT\n{\"channel\":\"stable\",\"schema\":\"dev.xenoid.ota-state/v1\",\"version\":\"0.9.3\"}\n");
            }
            if (cmd.contains(OtaManager.STAGED_MANIFEST)) {
                return okExec("PRESENT\n" + SIGNED_MANIFEST_JSON + "\n");
            }
            return okExec("ABSENT\n");
        };
        Map<String, Object> report = OtaManager.check(BuildConfig.VERSION_NAME, upgradeExec, 1, pub1);
        assertEquals(Boolean.TRUE, report.get("ok"));
        assertEquals(BuildConfig.VERSION_NAME, report.get("current"));
        assertEquals("stable", report.get("channel"));
        assertEquals(Boolean.TRUE, report.get("stagedManifestValid"));
        assertEquals(Boolean.TRUE, report.get("signatureVerified"));
        assertEquals("0.9.4", report.get("targetVersion"));
        assertEquals(Boolean.TRUE, report.get("updateAvailable"));

        // Current daemon already on 0.9.4 -> updateAvailable=false.
        Map<String, Object> currentReport = OtaManager.check("0.9.4", upgradeExec, 1, pub1);
        assertEquals(Boolean.FALSE, currentReport.get("updateAvailable"));

        // Wrong pubkey -> stagedManifestValid=false, updateAvailable=false.
        Map<String, Object> badSigReport = OtaManager.check(BuildConfig.VERSION_NAME, upgradeExec, 1, hex(VEC2_PUB_HEX));
        assertEquals(Boolean.FALSE, badSigReport.get("stagedManifestValid"));
        assertEquals("ota_signature_invalid", badSigReport.get("stagedManifestError"));
        assertEquals(Boolean.FALSE, badSigReport.get("updateAvailable"));

        // Unreadable/symlink state file fails safely with stateError.
        OtaManager.CommandExecutor symlinkExec = cmd -> {
            if (cmd.contains(OtaManager.STATE)) return failExec("symlink detected");
            return okExec("ABSENT\n");
        };
        Map<String, Object> symlinkReport = OtaManager.check(BuildConfig.VERSION_NAME, symlinkExec, 1, null);
        assertEquals("ota_state_unreadable", symlinkReport.get("stateError"));
        assertEquals(Boolean.FALSE, symlinkReport.get("updateAvailable"));
    }

    @Test
    @SuppressWarnings("unchecked")
    public void applyWritesCanonicalStateAtomicallyAndRedactsActions() throws Exception {
        List<String> commands = new ArrayList<>();
        StringBuilder decodedPayload = new StringBuilder();
        OtaManager.CommandExecutor capturingExec = cmd -> {
            commands.add(cmd);
            if (cmd.contains("ABSENT")) {
                return okExec("ABSENT\n");
            }
            if (cmd.contains("base64 -d")) {
                int start = cmd.indexOf("printf %s '") + "printf %s '".length();
                int end = cmd.indexOf("' | base64 -d", start);
                String chunk = cmd.substring(start, end);
                decodedPayload.append(new String(Base64.getDecoder().decode(chunk), StandardCharsets.UTF_8));
            }
            return okExec("sensitive-raw-rootd-output-must-not-leak");
        };

        Map<String, Object> result = OtaManager.apply("beta", BuildConfig.VERSION_NAME, capturingExec, 1, null);
        assertEquals(Boolean.TRUE, result.get("ok"));
        assertEquals(Boolean.TRUE, result.get("staged"));
        assertEquals(BuildConfig.VERSION_NAME, result.get("version"));
        assertEquals("beta", result.get("channel"));

        // Verify atomic tmp -> mv sequence in executed commands.
        boolean sawPrepare = false;
        boolean sawWrite = false;
        boolean sawPublish = false;
        for (String cmd : commands) {
            if (cmd.contains("set -C") && cmd.contains("/.state-")) sawPrepare = true;
            if (cmd.contains("base64 -d >>")) sawWrite = true;
            if (cmd.contains("chmod 644") && cmd.contains("mv -f") && cmd.contains(OtaManager.STATE)) sawPublish = true;
        }
        assertTrue("missing atomic tmp prepare", sawPrepare);
        assertTrue("missing base64 payload write", sawWrite);
        assertTrue("missing atomic mv publish", sawPublish);

        // Verify canonical JSON written to state.json.
        JSONObject writtenState = new JSONObject(decodedPayload.toString().trim());
        assertEquals(OtaManager.STATE_SCHEMA, writtenState.getString("schema"));
        assertEquals(BuildConfig.VERSION_NAME, writtenState.getString("version"));
        assertEquals("beta", writtenState.getString("channel"));
        assertEquals(1, writtenState.getInt("runtimeSchema"));

        // Verify returned actions are strictly redacted (no raw stdout/stderr/command).
        List<Map<String, Object>> actions = (List<Map<String, Object>>) result.get("actions");
        assertNotNull(actions);
        assertFalse(actions.isEmpty());
        for (Map<String, Object> action : actions) {
            assertFalse(action.containsKey("stdout"));
            assertFalse(action.containsKey("stderr"));
            assertFalse(action.containsKey("command"));
            assertTrue(action.containsKey("name"));
            assertTrue(action.containsKey("ok"));
            assertTrue(action.containsKey("required"));
        }
    }

    @Test
    public void applyCleansUpOnPublishFailureAndRejectsInvalidInputs() {
        List<String> commands = new ArrayList<>();
        OtaManager.CommandExecutor failingPublish = cmd -> {
            commands.add(cmd);
            if (cmd.contains("ABSENT")) return okExec("ABSENT\n");
            if (cmd.contains("mv -f")) return failExec("disk full");
            return okExec("");
        };
        Map<String, Object> failed = OtaManager.apply("stable", BuildConfig.VERSION_NAME, failingPublish, 1, null);
        assertEquals(Boolean.FALSE, failed.get("ok"));
        assertEquals(Boolean.FALSE, failed.get("staged"));
        assertEquals("ota_apply_failed", failed.get("error"));
        boolean sawCleanup = false;
        for (String cmd : commands) {
            if (cmd.startsWith("rm -f -- ") && cmd.contains("/.state-")) {
                sawCleanup = true;
            }
        }
        assertTrue("failed publish must clean up temp staging file", sawCleanup);

        // Invalid channel throws JsonRequest.InvalidRequest.
        for (String badChannel : new String[] {"", "UPPER", "../escape", "a;id", "bad space"}) {
            assertThrows(badChannel, JsonRequest.InvalidRequest.class,
                    () -> OtaManager.apply(badChannel, BuildConfig.VERSION_NAME, failingPublish, 1, null));
        }

        // Invalid staged manifest blocks apply without writing state.
        List<String> blockedCmds = new ArrayList<>();
        OtaManager.CommandExecutor badStagedExec = cmd -> {
            blockedCmds.add(cmd);
            if (cmd.contains(OtaManager.STAGED_MANIFEST)) {
                return okExec("PRESENT\n" + UNSIGNED_MANIFEST_JSON + "\n");
            }
            return okExec("ABSENT\n");
        };
        Map<String, Object> blocked = OtaManager.apply(
                "stable", BuildConfig.VERSION_NAME, badStagedExec, 1, hex(VEC1_PUB_HEX));
        assertEquals(Boolean.FALSE, blocked.get("ok"));
        assertEquals("ota_signature_required", blocked.get("error"));
        for (String cmd : blockedCmds) {
            assertFalse("must not write state when staged manifest verification fails", cmd.contains("mv -f"));
        }
    }

    @Test
    public void versionComparisonMatchesSemVerRules() {
        assertTrue(OtaManager.compareVersions("0.9.3", "0.9.4") < 0);
        assertTrue(OtaManager.compareVersions("0.9.3", "0.10.0") < 0);
        assertEquals(0, OtaManager.compareVersions("0.9.3", "0.9.3"));
        assertEquals(0, OtaManager.compareVersions("1.0", "1.0.0"));
        assertTrue(OtaManager.compareVersions("1.0.0-rc.1", "1.0.0") < 0);
        assertTrue(OtaManager.compareVersions("1.0.0", "1.0.0-rc.1") > 0);
        assertTrue(OtaManager.compareVersions("1.0.0-alpha.2", "1.0.0-alpha.10") < 0);
        assertTrue(OtaManager.isUpdateAvailable("0.9.3", "0.9.4"));
        assertFalse(OtaManager.isUpdateAvailable("0.9.4", "0.9.3"));
        assertFalse(OtaManager.isUpdateAvailable("0.9.3", "0.9.3"));
    }
}
