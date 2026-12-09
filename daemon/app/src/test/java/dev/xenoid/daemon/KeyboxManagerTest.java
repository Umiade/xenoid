package dev.xenoid.daemon;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import org.json.JSONObject;
import org.junit.Test;

public class KeyboxManagerTest {
    private static final long EPOCH = 1234567890123L;
    private static final String ACK = "{\"type\":\"ack\",\"ok\":true,\"epoch\":" + EPOCH
            + ",\"profilesApplied\":1,\"profilesFailed\":0}";

    private static JSONObject frame(byte[] xml, byte[] seed, long epoch, boolean migrate)
            throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        KeyboxManager.writeControlFrame(output, xml, seed, epoch,
                new JSONObject().put("mode", "generation"), migrate);
        return new JSONObject(output.toString(StandardCharsets.UTF_8.name()));
    }

    private static boolean acknowledges(String ack, long epoch) {
        return TeesimControlClient.isConfigAck(ack.getBytes(StandardCharsets.UTF_8), epoch, 1);
    }

    private static byte[] seed(int fill) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) fill);
        return bytes;
    }

    private static void assertSameBootIdentity(JSONObject before, JSONObject after) throws Exception {
        JSONObject expected = before.getJSONObject("bootInfo");
        JSONObject actual = after.getJSONObject("bootInfo");
        assertEquals(expected.getString("verifiedBootKey"), actual.getString("verifiedBootKey"));
        assertEquals(expected.getString("verifiedBootHash"), actual.getString("verifiedBootHash"));
    }

    @Test public void configuredCheckPreservesCredentialsAndDoesNotMigrateKeys() throws Exception {
        byte[] credential = "generated fixture bytes".getBytes(StandardCharsets.UTF_8);
        byte[] wrappingSeed = seed(42);
        JSONObject original = frame(credential, wrappingSeed, EPOCH - 1, true);
        assertTrue(original.getBoolean("migrateAttestationKeys"));

        String result = KeyboxManager.revalidate(true, wrappingSeed, credential, seed(42),
                (xml, seed, migrate) -> {
                    JSONObject config = frame(xml, seed, EPOCH, migrate);
                    JSONObject profile = config.getJSONArray("profiles").getJSONObject(0);
                    assertEquals("default", profile.getString("id"));
                    assertArrayEquals(credential, Base64.getDecoder().decode(profile.getString("keyboxB64")));
                    assertSameBootIdentity(original, config);
                    assertFalse(config.optBoolean("migrateAttestationKeys"));
                    return acknowledges(ACK, config.getLong("epoch")) ? "ok" : "native_rejected";
                });
        assertEquals("ok", result);
    }

    @Test public void unconfiguredCheckAcknowledgesEmptyConfigWithExistingIdentity() throws Exception {
        byte[] wrappingSeed = seed(42);
        JSONObject original = frame(null, wrappingSeed, EPOCH - 1, false);
        String result = KeyboxManager.revalidate(false, wrappingSeed, null, null,
                (xml, seed, migrate) -> {
                    JSONObject config = frame(xml, seed, EPOCH, migrate);
                    JSONObject profile = config.getJSONArray("profiles").getJSONObject(0);
                    assertEquals("platform", profile.getString("id"));
                    assertEquals("", profile.getString("keyboxB64"));
                    assertSameBootIdentity(original, config);
                    assertFalse(config.optBoolean("migrateAttestationKeys"));
                    return acknowledges(ACK, config.getLong("epoch")) ? "ok" : "native_rejected";
                });
        assertEquals("ok", result);
    }

    @Test public void lostOrInconsistentPersistedStateIsNotCleared() throws Exception {
        KeyboxManager.ConfigExchange forbidden = (xml, seed, migrate) -> {
            fail("invalid desired state must not reach KeyMint");
            return null;
        };
        byte[] bits = {1, 2, 3};
        assertEquals("invalid_keybox", KeyboxManager.revalidate(true, seed(42), null, null, forbidden));
        assertEquals("invalid_keybox", KeyboxManager.revalidate(true, seed(42), bits, seed(43), forbidden));
        assertEquals("invalid_keybox", KeyboxManager.revalidate(false, seed(42), bits, seed(42), forbidden));
    }

    @Test public void rejectsMissingStaleNegativeAndMalformedAcksWithoutRetryOrClear() throws Exception {
        for (String ack : new String[] {
                "", "{}", ACK.substring(0, ACK.length() - 1),
                ACK.replace(Long.toString(EPOCH), Long.toString(EPOCH - 1)),
                ACK.replace("true", "false"), ACK.replace("true", "\"true\""),
                ACK.replace("\"profilesApplied\":1", "\"profilesApplied\":0"),
                ACK.replace("\"profilesFailed\":0", "\"profilesFailed\":1"),
                ACK.replace("\"ok\":true", "\"ok\":false,\"ok\":true"),
                ACK.replace("\"type\"", "type"),
        }) {
            AtomicInteger attempts = new AtomicInteger();
            String result = KeyboxManager.revalidate(true, seed(42), new byte[] {1}, seed(42),
                    (xml, seed, migrate) -> {
                        attempts.incrementAndGet();
                        return acknowledges(ack, EPOCH) ? "ok" : "native_rejected";
                    });
            assertEquals("native_rejected", result);
            assertEquals(1, attempts.get());
        }
    }
}
