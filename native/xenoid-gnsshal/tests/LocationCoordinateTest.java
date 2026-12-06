package dev.xenoid.daemon;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.Map;

/** Exercises the manager's actual numeric admission and cross-language digest. */
public final class LocationCoordinateTest {
    private static final String[] KEYS = {"latitude", "longitude", "altitudeM", "accuracyM", "speedMps", "bearingDeg"};
    private static Map<String, Object> coordinates() {
        Map<String, Object> result = new LinkedHashMap<>();
        double[] values = {1.3, 103.9, 17, 2, 0, 0};
        for (int i = 0; i < KEYS.length; i++) result.put(KEYS[i], values[i]);
        return result;
    }
    public static void main(String[] args) throws Exception {
        Method validate = LocationIdentityManager.class.getDeclaredMethod("validateGnss", Map.class);
        Method digest = LocationIdentityManager.class.getDeclaredMethod("gnssDigest", Map.class);
        validate.setAccessible(true); digest.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> clean = (Map<String, Object>) validate.invoke(null, coordinates());
        if (!args[0].equals(digest.invoke(null, clean))) throw new AssertionError("GNSS cross-language digest mismatch");
        for (String key : KEYS) {
            for (Object bad : new Object[]{true, false, null, "1", Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY}) {
                Map<String, Object> payload = coordinates(); payload.put(key, bad);
                try { validate.invoke(null, payload); throw new AssertionError("GNSS malformed coordinate accepted"); }
                catch (InvocationTargetException failure) {
                    if (!(failure.getCause() instanceof IllegalArgumentException)
                            || !"location_coords_invalid".equals(failure.getCause().getMessage())) throw failure;
                }
            }
        }
        Map<String, Object> boundary = coordinates();
        boundary.put("latitude", -90); boundary.put("longitude", 180); boundary.put("accuracyM", 500);
        validate.invoke(null, boundary);
        boundary.put("bearingDeg", 360);
        try { validate.invoke(null, boundary); throw new AssertionError("360 degree bearing accepted"); }
        catch (InvocationTargetException expected) { if (!(expected.getCause() instanceof IllegalArgumentException)) throw expected; }
        System.out.println("Daemon finite numeric admission and GNSS digest contracts passed");
    }
}
