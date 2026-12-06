package dev.xenoid.daemon;

import org.json.JSONArray;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/** Canonical v1 policy shared by publication, native enforcement, and read-back. */
final class HidePolicy {
    static final String SCHEMA = "dev.xenoid.hide/v1";
    static final int MAX_ENTRIES = 64;
    static final int MAX_BYTES = 65536;
    private static final List<String> FIELDS = Arrays.asList("schema", "hideRoot", "hideFrida",
            "hideHookFrameworks", "hideAdb", "propertyOverrides", "packageDenylist",
            "processNameDenylist", "tcpPortDenylist");
    private final Map<String, Object> values;

    private HidePolicy(Map<String, Object> values) { this.values = values; }

    static HidePolicy defaults() {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("schema", SCHEMA);
        values.put("hideRoot", true);
        values.put("hideFrida", true);
        values.put("hideHookFrameworks", true);
        values.put("hideAdb", true);
        Map<String, String> properties = new TreeMap<>();
        properties.put("ro.debuggable", "0");
        properties.put("ro.secure", "1");
        properties.put("ro.build.tags", "release-keys");
        properties.put("ro.adb.secure", "1");
        properties.put("service.adb.tcp.port", "-1");
        properties.put("init.svc.adbd", "stopped");
        values.put("propertyOverrides", properties);
        values.put("packageDenylist", new TreeSet<>(Arrays.asList("com.topjohnwu.magisk",
                "org.lsposed.manager", "re.frida.server")));
        values.put("processNameDenylist", new TreeSet<>(Arrays.asList("frida-server",
                "magiskd", "zygisk", "adbd")));
        values.put("tcpPortDenylist", Collections.singleton(5555));
        return new HidePolicy(values);
    }

    static HidePolicy parse(JSONObject input) {
        if (input.length() == 0) return defaults();
        if (!SCHEMA.equals(input.opt("schema"))) throw new JsonRequest.InvalidRequest();
        for (Iterator<String> keys = input.keys(); keys.hasNext();) {
            if (!FIELDS.contains(keys.next())) throw new JsonRequest.InvalidRequest();
        }
        Map<String, Object> values = defaults().values;
        for (String name : Arrays.asList("hideRoot", "hideFrida", "hideHookFrameworks", "hideAdb")) {
            if (!input.has(name)) continue;
            Object value = input.opt(name);
            if (!(value instanceof Boolean)) throw new JsonRequest.InvalidRequest();
            values.put(name, value);
        }
        if (input.has("propertyOverrides")) {
            Object supplied = input.opt("propertyOverrides");
            if (!(supplied instanceof JSONObject)) throw new JsonRequest.InvalidRequest();
            JSONObject object = (JSONObject) supplied;
            if (object.length() > MAX_ENTRIES) throw new JsonRequest.InvalidRequest();
            Map<String, String> properties = new TreeMap<>();
            for (Iterator<String> keys = object.keys(); keys.hasNext();) {
                String name = keys.next();
                Object value = object.opt(name);
                if (!name.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}") || name.startsWith("ctl.")
                        || !(value instanceof String) || ((String) value).indexOf('\0') >= 0
                        || ((String) value).getBytes(StandardCharsets.UTF_8).length >= 92) {
                    throw new JsonRequest.InvalidRequest();
                }
                properties.put(name, (String) value);
            }
            values.put("propertyOverrides", properties);
        }
        for (String field : Arrays.asList("packageDenylist", "processNameDenylist", "tcpPortDenylist")) {
            if (!input.has(field)) continue;
            Object supplied = input.opt(field);
            if (!(supplied instanceof JSONArray)) throw new JsonRequest.InvalidRequest();
            JSONArray list = (JSONArray) supplied;
            if (list.length() > MAX_ENTRIES) throw new JsonRequest.InvalidRequest();
            if ("tcpPortDenylist".equals(field)) {
                TreeSet<Integer> ports = new TreeSet<>();
                for (int index = 0; index < list.length(); index++) {
                    Object value = list.opt(index);
                    int port;
                    if (value instanceof Integer || value instanceof Long) {
                        long number = ((Number) value).longValue();
                        if (number < 1 || number > 65535) throw new JsonRequest.InvalidRequest();
                        port = (int) number;
                    } else if (value instanceof String && ((String) value).matches("[1-9][0-9]{0,4}")) {
                        port = Integer.parseInt((String) value);
                        if (port > 65535) throw new JsonRequest.InvalidRequest();
                    } else {
                        throw new JsonRequest.InvalidRequest();
                    }
                    if (!ports.add(port)) throw new JsonRequest.InvalidRequest();
                }
                values.put(field, ports);
            } else {
                TreeSet<String> entries = new TreeSet<>();
                for (int index = 0; index < list.length(); index++) {
                    Object value = list.opt(index);
                    if (!(value instanceof String)) throw new JsonRequest.InvalidRequest();
                    String text = (String) value;
                    int bound = "packageDenylist".equals(field) ? 256 : 128;
                    if (text.trim().isEmpty() || text.getBytes(StandardCharsets.UTF_8).length >= bound) {
                        throw new JsonRequest.InvalidRequest();
                    }
                    for (int character = 0; character < text.length(); character++) {
                        if (text.charAt(character) < 0x20 || text.charAt(character) == 0x7f) {
                            throw new JsonRequest.InvalidRequest();
                        }
                    }
                    if ("packageDenylist".equals(field)
                            && !text.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) {
                        throw new JsonRequest.InvalidRequest();
                    }
                    if (!entries.add(text)) throw new JsonRequest.InvalidRequest();
                }
                values.put(field, entries);
            }
        }
        return new HidePolicy(values);
    }

    String canonicalJson() {
        String result = Json.stringify(values);
        if (result.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) throw new JsonRequest.InvalidRequest();
        return result;
    }

    @SuppressWarnings("unchecked")
    Iterable<String> packageDenylist() { return (Iterable<String>) values.get("packageDenylist"); }
}
