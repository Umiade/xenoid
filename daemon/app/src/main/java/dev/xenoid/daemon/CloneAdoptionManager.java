package dev.xenoid.daemon;

import android.content.Context;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Adopts an offline data clone before the proxy or its agent channel is made available. */
final class CloneAdoptionManager {
    static final String SCHEMA = "dev.xenoid.clone-adoption/v1";
    private static final int MAX_MARKER_BYTES = 512;
    private static final Pattern OPERATION_ID = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern MARKER_STAT = Pattern.compile(
            "[0-9]{1,20}:[0-9]{1,20}:0:0:600:1:([1-9][0-9]{0,2})");
    private static final String STAT_FORMAT = "stat -c %d:%i:%u:%g:%a:%h:%s";

    // This file is deliberately unreadable by the app UID. Use only the existing
    // authenticated rootd channel; validate the path and pin the actual opened file
    // before reading. cd keeps operations relative to the checked, root-only directory.
    private static final String CHECK_MARKER =
            "set -eu;set -o pipefail;[ \"$(id -u)\" = 0 ];"
            + "p=/data/local/tmp;d=$p/xenoid-profile;f=clone-adoption-v1.json;"
            + "[ ! -L /data ];[ ! -L /data/local ];[ ! -L \"$p\" ];"
            + "[ \"$(readlink -f \"$p\")\" = \"$p\" ];"
            + "[ -d /data/local ];case \"$(stat -c %u:%g:%a /data/local)\" in "
            + "0:0:751|0:0:755|0:0:700) ;; *) exit 1;; esac;"
            + "[ -d \"$p\" ];case \"$(stat -c %u:%g:%a \"$p\")\" in "
            + "2000:2000:771|0:0:700) ;; *) exit 1;; esac;"
            + "[ ! -L \"$d\" ];if [ ! -e \"$d\" ];then printf 'absent\\n';exit 0;fi;"
            + "[ -d \"$d\" ];cd -P \"$d\";[ \"$(pwd -P)\" = \"$d\" ];"
            + "[ \"$(stat -c %u:%g:%a .)\" = 0:0:700 ];"
            + "[ ! -L \"$f\" ];if [ ! -e \"$f\" ];then printf 'absent\\n';exit 0;fi;"
            + "[ -f \"$f\" ];"
            + "m=$(" + STAT_FORMAT + " \"$f\");n=${m##*:};"
            + "case \"$m\" in *:*:0:0:600:1:*) ;; *) exit 1;; esac;"
            + "[ \"$n\" -gt 0 ];[ \"$n\" -le " + MAX_MARKER_BYTES + " ];"
            + "exec 3<\"$f\";[ \"$(stat -Lc %d:%i:%u:%g:%a:%h:%s /proc/self/fd/0 <&3)\" = \"$m\" ];"
            + "b=$(head -c " + (MAX_MARKER_BYTES + 1) + " <&3 | base64 | tr -d '\\n');exec 3<&-;"
            + "[ \"$(" + STAT_FORMAT + " \"$f\")\" = \"$m\" ];"
            + "[ \"$(pwd -P)\" = \"$d\" ];";

    private final Supplier<ProxyStateStore> stores;
    private final RootCommand root;

    // The host provisions rootd only after this service is listening. Register the
    // owner here; read the marker only during authenticated bootstrap, when the
    // actual destination UUID is known independently of the copied /data image.
    static CloneAdoptionManager adopt(Context context) {
        Context application = context.getApplicationContext();
        return new CloneAdoptionManager(() -> ProxyStateStore.open(application), RootHelper::exec);
    }

    CloneAdoptionManager(Supplier<ProxyStateStore> stores, RootCommand root) {
        this.stores = stores;
        this.root = root;
    }

    Marker readMarker(int timeoutMs) throws AdoptionFailure {
        return readMarker(timeoutMs, null);
    }

    private Marker readMarker(int timeoutMs, RootHelper.ConnectionHandle connection)
            throws AdoptionFailure {
        String output = rootOutput(CHECK_MARKER + "printf 'present\\n%s\\n%s\\n' \"$m\" \"$b\"",
                timeoutMs, connection);
        if ("absent\n".equals(output)) return null;
        String[] lines = output.split("\n", -1);
        if (lines.length != 4 || !"present".equals(lines[0]) || !lines[3].isEmpty()
                || lines[2].length() > ((MAX_MARKER_BYTES + 2) / 3) * 4) {
            throw invalidMarker();
        }
        Matcher metadata = MARKER_STAT.matcher(lines[1]);
        if (!metadata.matches()) throw invalidMarker();
        try {
            byte[] bytes = Base64.getDecoder().decode(lines[2]);
            if (bytes.length != Integer.parseInt(metadata.group(1))
                    || bytes.length > MAX_MARKER_BYTES
                    || !Base64.getEncoder().encodeToString(bytes).equals(lines[2])) {
                throw invalidMarker();
            }
            String json = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
            JsonRequest request = new JsonRequest(json).requireKeys(
                    "schema", "sourceInstanceId", "destinationInstanceId", "operationId");
            String source = request.requireNonEmptyString("sourceInstanceId");
            String destination = request.requireNonEmptyString("destinationInstanceId");
            String operation = request.requireNonEmptyString("operationId");
            if (!SCHEMA.equals(request.requireNonEmptyString("schema"))
                    || !BootstrapCoordinator.isInstanceId(source)
                    || !BootstrapCoordinator.isInstanceId(destination)
                    || source.equals(destination) || !OPERATION_ID.matcher(operation).matches()) {
                throw invalidMarker();
            }
            return new Marker(source, destination, operation, lines[1], lines[2]);
        } catch (IllegalArgumentException | CharacterCodingException ignored) {
            throw invalidMarker();
        }
    }

    static void verifyIdentity(Marker marker, String requested, String pinned)
            throws AdoptionFailure {
        if (!marker.destinationInstanceId.equals(requested)
                || (pinned != null && !pinned.equals(marker.sourceInstanceId)
                && !pinned.equals(marker.destinationInstanceId))) {
            throw new AdoptionFailure("instance_identity_mismatch");
        }
    }

    AdoptedProxy finish(Marker marker, String requested, PinnedIdentity identity,
            int timeoutMs, RootHelper.ConnectionHandle connection)
            throws AdoptionFailure, BootstrapCoordinator.IdentityFailure {
        String pinned = identity.read();
        verifyIdentity(marker, requested, pinned);
        if (!marker.sameFile(readMarker(timeoutMs, connection))) throw invalidMarker();
        ProxyStateStore store;
        ProxyStateStore.LoadedState state;
        try {
            store = stores.get();
            state = store.adoptClone(marker);
        } catch (ProxyStateStore.StateException failure) {
            throw new AdoptionFailure(failure.code);
        } catch (RuntimeException failure) {
            throw new AdoptionFailure("clone_adoption_unavailable");
        }
        // Both the rekeyed state and bootstrap pin must be durable before consuming the marker.
        identity.commit(requested);
        String output = rootOutput(CHECK_MARKER
                + "[ \"$m\" = " + RootHelper.shellQuote(marker.metadata) + " ];"
                + "[ \"$b\" = " + RootHelper.shellQuote(marker.encoded) + " ];"
                + "rm -- \"$f\";sync;printf 'removed\\n'", timeoutMs, connection);
        if (!"removed\n".equals(output)) throw invalidMarker();
        return new AdoptedProxy(store, state);
    }

    private String rootOutput(String command, int timeoutMs, RootHelper.ConnectionHandle handle)
            throws AdoptionFailure {
        Map<String, Object> result = root.exec(command, timeoutMs, handle);
        if (!Boolean.TRUE.equals(result.get("ok"))) {
            if ("rootd_command_failed".equals(result.get("errorCode"))) throw invalidMarker();
            throw new AdoptionFailure("clone_adoption_unavailable");
        }
        Object output = result.get("stdout");
        if (!(output instanceof String)) throw invalidMarker();
        return (String) output;
    }

    private static AdoptionFailure invalidMarker() {
        return new AdoptionFailure("clone_adoption_marker_invalid");
    }

    static final class Marker {
        final String sourceInstanceId;
        final String destinationInstanceId;
        final String operationId;
        private final String metadata;
        private final String encoded;

        private Marker(String source, String destination, String operation, String metadata,
                String encoded) {
            sourceInstanceId = source;
            destinationInstanceId = destination;
            operationId = operation;
            this.metadata = metadata;
            this.encoded = encoded;
        }

        boolean sameFile(Marker other) {
            return other != null && metadata.equals(other.metadata) && encoded.equals(other.encoded);
        }
    }

    static final class AdoptedProxy {
        final ProxyStateStore store;
        final ProxyStateStore.LoadedState state;

        AdoptedProxy(ProxyStateStore store, ProxyStateStore.LoadedState state) {
            this.store = store;
            this.state = state;
        }
    }

    interface PinnedIdentity {
        String read() throws BootstrapCoordinator.IdentityFailure;
        void commit(String instanceId) throws BootstrapCoordinator.IdentityFailure;
    }

    interface RootCommand {
        Map<String, Object> exec(String command, int timeoutMs, RootHelper.ConnectionHandle handle);
    }

    static final class AdoptionFailure extends Exception {
        final String code;

        AdoptionFailure(String code) {
            super(code);
            this.code = code;
        }
    }
}
