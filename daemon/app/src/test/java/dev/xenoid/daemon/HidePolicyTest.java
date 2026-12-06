package dev.xenoid.daemon;

import static org.junit.Assert.*;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

public class HidePolicyTest {
    private static JSONObject policy() throws Exception {
        return new JSONObject(HidePolicy.defaults().canonicalJson());
    }

    @Test public void canonicalPolicyRoundTripsAndPreservesExplicitEmptyLists() throws Exception {
        JSONObject input = policy();
        input.put("hideRoot", false);
        input.put("hideFrida", false);
        input.put("hideHookFrameworks", false);
        input.put("hideAdb", false);
        input.put("packageDenylist", new JSONArray());
        input.put("processNameDenylist", new JSONArray());
        input.put("tcpPortDenylist", new JSONArray());
        input.put("propertyOverrides", new JSONObject());
        String canonical = HidePolicy.parse(input).canonicalJson();
        assertEquals(canonical, HidePolicy.parse(new JSONObject(canonical)).canonicalJson());
        JSONObject value = new JSONObject(canonical);
        assertFalse(value.getBoolean("hideRoot"));
        assertFalse(value.getBoolean("hideAdb"));
        assertEquals(0, value.getJSONArray("packageDenylist").length());
        assertEquals(0, value.getJSONArray("tcpPortDenylist").length());
        assertEquals(0, value.getJSONObject("propertyOverrides").length());
    }

    @Test public void mixedPortFormsNormalizeWithoutDuplicateOrTruncatedRules() throws Exception {
        JSONObject input = policy();
        input.put("tcpPortDenylist", new JSONArray("[65535,\"5555\",1]"));
        assertEquals("[1,5555,65535]", new JSONObject(HidePolicy.parse(input).canonicalJson())
                .getJSONArray("tcpPortDenylist").toString());
        for (String ports : new String[]{"[0]", "[65536]", "[-1]", "[1.0]", "[true]", "[null]",
                "[\"05555\"]", "[\"1x\"]", "[5555,\"5555\"]"}) {
            input.put("tcpPortDenylist", new JSONArray(ports));
            assertThrows(ports, JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(input));
        }
    }

    @Test public void propertyOverridesHonorByteBoundsAndEscapes() throws Exception {
        JSONObject input = policy();
        JSONObject overrides = new JSONObject();
        String escaped = "quoted\" backslash\\ newline\n\u4e2d\u6587";
        overrides.put("persist.example.value", escaped);
        input.put("propertyOverrides", overrides);
        assertEquals(escaped, new JSONObject(HidePolicy.parse(input).canonicalJson())
                .getJSONObject("propertyOverrides").getString("persist.example.value"));
        StringBuilder large = new StringBuilder();
        for (int i = 0; i < 31; i++) large.append('\u4e2d');
        overrides.put("persist.example.value", large.toString());
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(input));
        overrides.put("persist.example.value", "bad\0value");
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(input));
        overrides.remove("persist.example.value");
        overrides.put("ctl.restart", "zygote");
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(input));
    }

    @Test public void wrongTypesUnknownFieldsAndOversizedListsAreRejected() throws Exception {
        for (String field : new String[]{"hideRoot", "hideFrida", "hideHookFrameworks", "hideAdb"}) {
            JSONObject input = policy();
            input.put(field, "true");
            assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(input));
        }
        JSONObject unknown = policy().put("unrecognized", true);
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(unknown));
        JSONObject invalidPackage = policy().put("packageDenylist", new JSONArray("[\"app; reboot\"]"));
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(invalidPackage));
        JSONObject invalidProcess = policy().put("processNameDenylist", new JSONArray().put("\n"));
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(invalidProcess));
        JSONArray processes = new JSONArray();
        for (int i = 0; i < 65; i++) processes.put("worker" + i);
        JSONObject tooMany = policy().put("processNameDenylist", processes);
        assertThrows(JsonRequest.InvalidRequest.class, () -> HidePolicy.parse(tooMany));
    }

    @Test public void legacyWrappedStoredPolicyUnwrapsCleanly() throws Exception {
        JSONObject legacyEmpty = new JSONObject("{\"policy\":{}}");
        assertEquals(HidePolicy.defaults().canonicalJson(),
                HidePolicy.parse(HideManager.unwrapStoredPolicy(legacyEmpty)).canonicalJson());
        JSONObject legacyWrapped = new JSONObject().put("policy", policy().put("hideAdb", false));
        assertFalse(new JSONObject(HidePolicy.parse(HideManager.unwrapStoredPolicy(legacyWrapped)).canonicalJson())
                .getBoolean("hideAdb"));
    }
}
