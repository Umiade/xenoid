package dev.xenoid.daemon;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;

/**
 * Invisible trampoline activity for explicit daemon bootstrap and authorized
 * Camera2 self-tests. Never renders an in-guest settings UI or steals input focus.
 */
public class MainActivity extends Activity {
    static final String EXTRA_BOOTSTRAP = "bootstrap";
    static final String EXTRA_CAMERA_SELF_TEST_RUN_ID = "cameraSelfTestRunId";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getWindow() != null) {
            getWindow().addFlags(
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE
                    | WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE
            );
        }
        handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(Intent intent) {
        requestDaemonService();

        if (intent != null && intent.getBooleanExtra(EXTRA_BOOTSTRAP, false)) {
            moveTaskToBack(true);
            finish();
            return;
        }

        if (intent != null && intent.hasExtra(EXTRA_CAMERA_SELF_TEST_RUN_ID)) {
            String runId;
            try {
                runId = intent.getStringExtra(EXTRA_CAMERA_SELF_TEST_RUN_ID);
            } catch (RuntimeException ignored) {
                moveTaskToBack(true);
                finish();
                return;
            }
            boolean accepted = CameraSelfTest.startAuthorized(this, runId, new Runnable() {
                @Override
                public void run() {
                    finish();
                }
            });
            if (!accepted) {
                moveTaskToBack(true);
                finish();
            }
            return;
        }

        // Reject any bare or unexpected launch without exposing any UI.
        moveTaskToBack(true);
        finish();
    }

    private void requestDaemonService() {
        startForegroundService(new Intent(this, XenoidDaemonService.class));
    }
}
