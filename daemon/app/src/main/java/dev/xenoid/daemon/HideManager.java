package dev.xenoid.daemon;

import java.util.*;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

final class HideManager {
    private static final String DIRECTORY = "/data/local/tmp/xenoid-hide";
    private static final String POLICY = DIRECTORY + "/policy.json";
    private static final String HELPER = "/data/local/tmp/xenoid-hide-helper";

    static Map<String,Object> status() {
        Map<String,Object> nativeStatus = RootHelper.exec(
                "test -x /data/local/tmp/xenoid-hide-helper && " +
                "/data/local/tmp/xenoid-hide-helper status");
        Map<String,Object> overlayStatus = RootHelper.exec(
                "test -x /system/bin/xenoid-overlay-helper && " +
                "/system/bin/xenoid-overlay-helper status-json");
        Map<String,Object> propertyStatus = RootHelper.exec(
                "test \"$(getprop ro.boot.verifiedbootstate)\" = green && " +
                "test \"$(getprop ro.boot.flash.locked)\" = 1 && " +
                "test \"$(getprop ro.boot.vbmeta.device_state)\" = locked && " +
                "test \"$(getprop ro.boot.veritymode)\" = enforcing");
        boolean active = actionOk(nativeStatus) && actionOk(overlayStatus) && actionOk(propertyStatus);

        Map<String,Object> out = new LinkedHashMap<>();
        out.put("ok", active);
        out.put("policyVersion", "dev.xenoid.hide/v1");
        out.put("surfaces", Arrays.asList("filesystem", "properties", "packages", "processes", "network"));
        out.put("active", active);
        out.put("native", nativeStatus);
        out.put("overlay", overlayStatus);
        out.put("properties", propertyStatus);
        if (!active) out.put("error", "one or more Android protection layers are inactive");
        return out;
    }

    static Map<String,Object> apply(String rawJson) {
        JSONObject supplied = new JsonRequest(rawJson).requireKeys("policy").requireObject("policy");
        if (supplied.length() == 0) {
            Map<String, Object> stored = RootHelper.exec("set -eu; if [ -e " + POLICY
                    + " ] || [ -L " + POLICY + " ]; then test ! -L " + POLICY
                    + "; test -f " + POLICY + "; cat " + POLICY + "; else printf '{}'; fi");
            if (!actionOk(stored)) return failure("hide_policy_unavailable");
            supplied = unwrapStoredPolicy(
                    new JSONObject(JsonRequest.parseObject(String.valueOf(stored.get("stdout")), true)));
        }
        HidePolicy policy = HidePolicy.parse(supplied);
        List<Object> actions = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        if (!stagePolicy(policy, actions, failures)) {
            return result(actions, failures, false);
        }
        addAction(actions, failures, "native-helper", HELPER + " apply " + POLICY, true);
        addAction(actions, failures, "property-area",
                "if [ -x /system/bin/xenoid-prop-area ]; then "
                + "/system/bin/xenoid-prop-area --identity --policy " + POLICY + "; "
                + "elif [ -x /data/local/tmp/xenoid-prop-area ]; then "
                + "/data/local/tmp/xenoid-prop-area --identity --policy " + POLICY
                + "; else exit 127; fi >/data/local/tmp/xenoid-prop-area.log 2>&1", true);
        addAction(actions, failures, "property-verification",
                "test \"$(getprop ro.boot.verifiedbootstate)\" = green && "
                + "test \"$(getprop ro.boot.flash.locked)\" = 1 && "
                + "test \"$(getprop ro.boot.vbmeta.device_state)\" = locked && "
                + "test \"$(getprop ro.boot.veritymode)\" = enforcing", true);
        for (String pkg : policy.packageDenylist()) {
            addAction(actions, failures, "package-policy",
                    "if pm path " + RootHelper.shellQuote(pkg) + " >/dev/null 2>&1; then "
                    + "pm hide --user 0 " + RootHelper.shellQuote(pkg) + " >/dev/null 2>&1 || "
                    + "pm suspend --user 0 " + RootHelper.shellQuote(pkg) + " >/dev/null 2>&1; fi", true);
        }
        addAction(actions, failures, "overlay",
                "/system/bin/xenoid-overlay-helper apply >/data/local/tmp/xenoid-overlay.log 2>&1", true);
        addAction(actions, failures, "native-verification", HELPER + " status", true);
        addAction(actions, failures, "overlay-verification", "/system/bin/xenoid-overlay-helper status-json", true);
        return result(actions, failures, true);
    }

    static JSONObject unwrapStoredPolicy(JSONObject stored) {
        if (stored.length() == 1 && stored.has("policy")) {
            Object inner = stored.opt("policy");
            if (inner instanceof JSONObject) return (JSONObject) inner;
        }
        return stored;
    }

    private static Map<String, Object> failure(String error) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", false);
        result.put("error", error);
        return result;
    }

    private static Map<String, Object> result(List<Object> actions, List<String> failures, boolean staged) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", failures.isEmpty());
        result.put("accepted", staged);
        result.put("policyVersion", HidePolicy.SCHEMA);
        result.put("restartRequired", staged);
        result.put("actions", actions);
        result.put("failures", failures);
        if (!failures.isEmpty()) result.put("error", "hide_apply_failed");
        return result;
    }

    private static boolean stagePolicy(HidePolicy policy, List<Object> actions, List<String> failures) {
        String staging = DIRECTORY + "/.policy-" + UUID.randomUUID().toString().replace("-", "") + ".json";
        String encoded = Base64.getEncoder().encodeToString(policy.canonicalJson().getBytes(StandardCharsets.UTF_8));
        addAction(actions, failures, "policy-prepare", "set -eu; test ! -L " + DIRECTORY
                + "; mkdir -p " + DIRECTORY + "; chown 0:0 " + DIRECTORY + "; chmod 755 " + DIRECTORY
                + "; umask 077; set -C; : > " + staging, true);
        if (!failures.isEmpty()) return false;
        try {
            // Bound each command below rootd's 4096-byte limit, including JSON/shell framing.
            for (int offset = 0; offset < encoded.length(); offset += 2048) {
                String chunk = encoded.substring(offset, Math.min(offset + 2048, encoded.length()));
                addAction(actions, failures, "policy-write", "set -eu; set -o pipefail; printf %s "
                        + RootHelper.shellQuote(chunk) + " | base64 -d >> " + staging, true);
                if (!failures.isEmpty()) return false;
            }
            addAction(actions, failures, "policy-publish", HELPER + " publish " + staging, true);
            return failures.isEmpty();
        } finally {
            addAction(actions, failures, "policy-cleanup", "rm -f -- " + staging, true);
        }
    }

    private static boolean actionOk(Map<String,Object> result) {
        return Boolean.TRUE.equals(result.get("ok"));
    }

    private static void addAction(List<Object> actions, List<String> failures,
                                  String name, String command, boolean required) {
        Map<String,Object> result = RootHelper.exec(command);
        Map<String, Object> action = new LinkedHashMap<>();
        action.put("name", name);
        action.put("ok", actionOk(result));
        action.put("required", required);
        if (!actionOk(result)) action.put("error", "hide_action_failed");
        actions.add(action);
        if (required && !actionOk(result)) failures.add(name);
    }

}
