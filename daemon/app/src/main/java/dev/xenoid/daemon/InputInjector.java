package dev.xenoid.daemon;

import android.os.SystemClock;
import android.view.InputEvent;
import android.view.KeyEvent;

import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.Map;

/** System-UID text injection without spawning the shell `input` binary. */
final class InputInjector {
    private static final int INJECT_INPUT_EVENT_MODE_ASYNC = 0;
    private static final int VIRTUAL_KEYBOARD_DEVICE_ID = -1;

    private InputInjector() { }

    static Map<String, Object> text(String text) {
        Map<String, Object> result = new LinkedHashMap<>();
        if (text == null || text.isEmpty() || text.length() > 2048 || text.indexOf('\0') >= 0) {
            result.put("ok", false);
            result.put("error", "invalid_request");
            return result;
        }
        try {
            Class<?> managerClass = Class.forName("android.hardware.input.InputManager");
            Method getInstance = managerClass.getDeclaredMethod("getInstance");
            getInstance.setAccessible(true);
            Object manager = getInstance.invoke(null);
            Method inject = managerClass.getDeclaredMethod(
                    "injectInputEvent", InputEvent.class, Integer.TYPE);
            inject.setAccessible(true);
            KeyEvent event = new KeyEvent(SystemClock.uptimeMillis(), text,
                    VIRTUAL_KEYBOARD_DEVICE_ID, 0);
            Object accepted = inject.invoke(manager, event, INJECT_INPUT_EVENT_MODE_ASYNC);
            result.put("ok", Boolean.TRUE.equals(accepted));
            if (!Boolean.TRUE.equals(accepted)) result.put("error", "input_injection_rejected");
            return result;
        } catch (Throwable failure) {
            result.put("ok", false);
            result.put("error", "input_injection_unavailable");
            return result;
        }
    }
}
