package dev.xenoid.daemon;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.util.LinkedHashMap;
import java.util.Map;
import org.json.JSONObject;
import org.junit.Test;

public class JsonRequestTest {
    @Test public void escapedShellCommandsKeepTheirExactBytes() {
        assertEquals("printf '%s\\n' ce", new JsonRequest("{\"command\":\"printf '%s\\\\n' ce\"}")
                .requireNonEmptyString("command"));
        assertEquals("line1\nline2", new JsonRequest("{\"command\":\"line1\\nline2\"}")
                .requireNonEmptyString("command"));
        assertEquals("say \"hi\" / ok", new JsonRequest("{\"command\":\"say \\\"hi\\\" \\/ ok\"}")
                .requireNonEmptyString("command"));
        assertEquals("a / b\tc", new JsonRequest("{\"command\":\"a \\/ b\\tc\"}")
                .requireNonEmptyString("command"));
        assertEquals("\u4e2d\u6587\uD834\uDD1E", new JsonRequest("{\"command\":\"\u4e2d\u6587\\ud834\\udd1e\"}")
                .requireNonEmptyString("command"));
    }

    @Test public void missingOrCoercedCoordinatesAreRejected() {
        for (String value : new String[]{"null", "true", "\"12\"", "12.0", "12e0", "[]", "{}",
                "2147483648", "-2147483649"}) {
            JsonRequest request = new JsonRequest("{\"x\":" + value + "}");
            assertThrows(value, JsonRequest.InvalidRequest.class, () -> request.requireInt("x"));
        }
        assertThrows(JsonRequest.InvalidRequest.class, () -> new JsonRequest("{}").requireInt("x"));
        assertEquals(Integer.MAX_VALUE, new JsonRequest("{\"x\":2147483647}").requireInt("x"));
        assertEquals(Integer.MIN_VALUE, new JsonRequest("{\"x\":-2147483648}").requireInt("x"));
    }

    @Test public void nestedOrDuplicateFieldsCannotSupplyRequiredArguments() {
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"nested\":{\"x\":12}}").requireInt("x"));
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"x\":1,\"x\":2}"));
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"x\":1,\"\\u0078\":2}"));
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"x\":null,\"x\":2}"));
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"x\":1,\"y\":2,\"extra\":3}").requireKeys("x", "y"));
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"x\":1}").requireKeys("x", "y"));
    }

    @Test public void permissiveAndroidJsonExtensionsAndTrailingDataAreRejected() {
        for (String body : new String[]{"", "null", "[]", "{x:1}", "{'x':1}", "{\"x\":1,}",
                "{\"x\":1}{}", "{\"x\":NaN}", "{\"x\":Infinity}", "{\"x\":01}", "{\"x\":+1}",
                "{\"x\":1.}", "{\"x\":.1}", "{\"x\":1e}", "{\"x\":1e999}", "{\"x\":-}",
                "{\"x\":9223372036854775808}", "{\"x\":1/*comment*/}", "{\"x\":\"\\x00\"}",
                "{\"x\":\"\\ud800\"}", "{\"x\":\"\\udc00\"}", "{\"x\":\"raw\nline\"}",
                "{\"x\":1\u0662}"}) {
            assertThrows(body, JsonRequest.InvalidRequest.class, () -> new JsonRequest(body));
        }
    }

    @Test public void oversizedNestingAndValueCountsAreRejected() {
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"x\":[[[[[[[[1]]]]]]]]}"));
        StringBuilder body = new StringBuilder("{\"x\":[0");
        for (int count = 0; count < 2048; count++) body.append(",0");
        body.append("]}");
        assertThrows(JsonRequest.InvalidRequest.class, () -> new JsonRequest(body.toString()));
    }

    @Test public void profileDecimalsRemainSupportedWithoutWeakeningProxyNumbers() throws Exception {
        JsonRequest request = new JsonRequest("{\"profile\":{\"sensors\":[{\"resolution\":0.00239563}]},\"regenerateUnique\":false}");
        assertEquals(0.00239563, request.requireObject("profile").getJSONArray("sensors")
                .getJSONObject(0).getDouble("resolution"), 0.0);
        assertEquals(false, request.requireBoolean("regenerateUnique"));
        assertEquals(12L, ProxyManager.parseObject("{\"generation\":12}", 128).get("generation"));
        for (String body : new String[]{"{\"generation\":12.0}", "{\"generation\":12e0}",
                "{\"generation\":1,\"generation\":2}"}) {
            ProxyManager.ProxyException failure = assertThrows(ProxyManager.ProxyException.class,
                    () -> ProxyManager.parseObject(body, 128));
            assertEquals("invalid_request_body", failure.code);
        }
    }

    @Test public void fieldValuesAcceptScalarsButNotMissingNullOrContainers() {
        assertEquals("42", new JsonRequest("{\"value\":42}").requireScalarString("value"));
        assertEquals("false", new JsonRequest("{\"value\":false}").requireScalarString("value"));
        assertEquals("", new JsonRequest("{\"value\":\"\"}").requireScalarString("value"));
        for (String body : new String[]{"{}", "{\"value\":null}", "{\"value\":{}}", "{\"value\":[]}",
                "{\"value\":\"bad\\u0000value\"}"}) {
            assertThrows(JsonRequest.InvalidRequest.class,
                    () -> new JsonRequest(body).requireScalarString("value"));
        }
        for (String body : new String[]{"{}", "{\"field\":null}", "{\"field\":42}",
                "{\"field\":\"\"}", "{\"field\":\"  \"}"}) {
            assertThrows(JsonRequest.InvalidRequest.class,
                    () -> new JsonRequest(body).requireNonEmptyString("field"));
        }
        assertThrows(JsonRequest.InvalidRequest.class,
                () -> new JsonRequest("{\"regenerateUnique\":\"false\"}").requireBoolean("regenerateUnique"));
    }

    @Test public void googleIdentityResponsePreservesBooleansAndDigests() {
        String digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("ok", true);
        response.put("schema", "dev.xenoid.google-identity/v1");
        response.put("advertisingIdSha256", digest);
        response.put("gsfAndroidIdPresent", true);
        response.put("gsfAndroidIdSha256", digest);
        response.put("offlineSeeded", true);
        JsonRequest parsed = new JsonRequest(new JSONObject(response).toString());
        assertEquals(true, parsed.requireBoolean("ok"));
        assertEquals("dev.xenoid.google-identity/v1", parsed.requireNonEmptyString("schema"));
        assertEquals(digest, parsed.requireNonEmptyString("advertisingIdSha256"));
        assertEquals(true, parsed.requireBoolean("gsfAndroidIdPresent"));
        assertEquals(digest, parsed.requireNonEmptyString("gsfAndroidIdSha256"));
        assertEquals(true, parsed.requireBoolean("offlineSeeded"));
    }

    @Test public void optionalKeysAcceptExpectedBooleanAndRejectUnknownOrCoerced() {
        JsonRequest withoutOpt = new JsonRequest("{\"profile\":{},\"regenerateUnique\":false}")
                .requireKeysWithOptional(new String[]{"profile", "regenerateUnique"}, "validateOnly");
        assertEquals(false, withoutOpt.optionalBoolean("validateOnly", false));

        JsonRequest withOpt = new JsonRequest("{\"profile\":{},\"regenerateUnique\":false,\"validateOnly\":true}")
                .requireKeysWithOptional(new String[]{"profile", "regenerateUnique"}, "validateOnly");
        assertEquals(true, withOpt.optionalBoolean("validateOnly", false));

        assertThrows(JsonRequest.InvalidRequest.class, () ->
                new JsonRequest("{\"profile\":{},\"regenerateUnique\":false,\"extra\":1}")
                        .requireKeysWithOptional(new String[]{"profile", "regenerateUnique"}, "validateOnly"));
        assertThrows(JsonRequest.InvalidRequest.class, () ->
                new JsonRequest("{\"profile\":{},\"regenerateUnique\":false,\"validateOnly\":\"true\"}")
                        .optionalBoolean("validateOnly", false));
    }
}
