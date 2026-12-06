package dev.xenoid.daemon;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Test;

/** Exercising adoption with the real AES state store and failures at the root and pin boundaries. */
public final class CloneAdoptionManagerTest {
    private static final String SOURCE = "123e4567-e89b-42d3-a456-426614174000";
    private static final String DESTINATION = "223e4567-e89b-42d3-a456-426614174000";
    private static final String OTHER = "323e4567-e89b-42d3-a456-426614174000";
    private static final String OP = "0123456789abcdef0123456789abcdef";
    private static final String MARKER = "{\"destinationInstanceId\":\"" + DESTINATION
            + "\",\"operationId\":\"" + OP + "\",\"schema\":\"" + CloneAdoptionManager.SCHEMA
            + "\",\"sourceInstanceId\":\"" + SOURCE + "\"}";
    private static final String EPOCH =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String OTHER_EPOCH =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private static final ProxyStateStore.Source DESIRED = new ProxyStateStore.Source(
            "endpoint", "socks5://example.invalid:1080", "selected", false, false, false);

    @Test
    public void malformedMarkerAndTransportFailureAreNotAbsence() throws Exception {
        CloneAdoptionManager ordinary = new CloneAdoptionManager(null,
                (command, timeout, connection) -> ok("absent\n"));
        assertNull(ordinary.readMarker(1000));
        for (String invalid : new String[] {
                MARKER.replace("destinationInstanceId", "unknown"),
                MARKER.replace(DESTINATION, SOURCE),
                MARKER.replace(DESTINATION, DESTINATION.toUpperCase(java.util.Locale.ROOT)),
                MARKER.replace(OP, "0"),
                MARKER.replace("\"" + OP + "\"", "0"),
                MARKER.replace("\"" + DESTINATION + "\"", "null"),
                MARKER.replace("\"operationId\"", "'operationId'"),
                MARKER.replace("\"operationId\":\"" + OP + "\",",
                        "\"operationId\":\"" + OP + "\",\"operationId\":\"" + OP + "\","),
                MARKER + "\0",
        }) {
            CloneAdoptionManager manager = new CloneAdoptionManager(null,
                    (command, timeout, connection) -> ok(markerOutput(invalid, "1:42:0:0:600:1:")));
            expect("clone_adoption_marker_invalid", () -> manager.readMarker(1000));
        }
        for (String unsafeMetadata : new String[] {
                "1:42:2000:0:600:1:", "1:42:0:2000:600:1:", "1:42:0:0:644:1:",
                "1:42:0:0:600:2:", "1:42:0:0:4600:1:",
        }) {
            CloneAdoptionManager manager = new CloneAdoptionManager(null,
                    (command, timeout, connection) -> ok(markerOutput(MARKER, unsafeMetadata)));
            expect("clone_adoption_marker_invalid", () -> manager.readMarker(1000));
        }
        CloneAdoptionManager inaccessible = new CloneAdoptionManager(null,
                (command, timeout, connection) -> error("rootd_command_failed"));
        expect("clone_adoption_marker_invalid", () -> inaccessible.readMarker(1000));
        CloneAdoptionManager disconnected = new CloneAdoptionManager(null,
                (command, timeout, connection) -> error("rootd_unavailable"));
        expect("clone_adoption_unavailable", () -> disconnected.readMarker(1000));
    }

    @Test
    public void unrelatedBootstrapRequestOrReplacedMarkerCannotAdopt() throws Exception {
        Fixture fixture = new Fixture();
        byte[] oldPointer = fixture.fs.bytes(fixture.pointer);
        CloneAdoptionManager manager = fixture.manager();
        CloneAdoptionManager.Marker marker = manager.readMarker(1000);
        expect("instance_identity_mismatch", () -> manager.finish(marker, SOURCE, fixture, 1000, null));
        expect("instance_identity_mismatch", () -> manager.finish(marker, null, fixture, 1000, null));
        fixture.pin = OTHER;
        expect("instance_identity_mismatch", () -> manager.finish(marker, DESTINATION, fixture, 1000, null));
        fixture.pin = SOURCE;
        fixture.markerMetadata = "1:43:0:0:600:1:";
        expect("clone_adoption_marker_invalid", () -> manager.finish(marker, DESTINATION, fixture, 1000, null));
        assertEquals(SOURCE, fixture.pin);
        assertTrue(fixture.markerPresent);
        assertArrayEquals(oldPointer, fixture.fs.bytes(fixture.pointer));
    }

    @Test
    public void sourceStateDecryptionFailureKeepsMarkerPinAndCiphertext() throws Exception {
        Fixture fixture = new Fixture();
        byte[] oldPointer = fixture.fs.bytes(fixture.pointer);
        File keys = new File(fixture.root, ProxyStateStore.KEY_DIRECTORY);
        File key = new File(keys, fixture.fs.names(keys).get(0));
        byte[] wrong = fixture.fs.bytes(key);
        wrong[0] ^= 1;
        fixture.fs.putFile(key, wrong, 0600, fixture.fs.ownerUid());
        CloneAdoptionManager manager = fixture.manager();
        CloneAdoptionManager.Marker marker = manager.readMarker(1000);
        expect("proxy_state_key_mismatch", () -> manager.finish(marker, DESTINATION, fixture, 1000, null));
        assertEquals(SOURCE, fixture.pin);
        assertTrue(fixture.markerPresent);
        assertArrayEquals(oldPointer, fixture.fs.bytes(fixture.pointer));
        assertArrayEquals(wrong, fixture.fs.bytes(key));
    }

    @Test
    public void pinAndMarkerCleanupResumeAfterEveryInterruption() throws Exception {
        for (String phase : new String[] {"before-pin", "after-pin", "before-unlink", "after-unlink"}) {
            Fixture fixture = new Fixture();
            fixture.interruptAt = phase;
            CloneAdoptionManager manager = fixture.manager();
            CloneAdoptionManager.Marker marker = manager.readMarker(1000);
            try {
                manager.finish(marker, DESTINATION, fixture, 1000, null);
                fail(phase);
            } catch (BootstrapCoordinator.IdentityFailure failure) {
                assertEquals("bootstrap_identity_invalid", failure.code);
            } catch (CloneAdoptionManager.AdoptionFailure failure) {
                assertEquals("clone_adoption_unavailable", failure.code);
            }
            assertEquals(!"after-unlink".equals(phase), fixture.markerPresent);
            assertEquals("before-pin".equals(phase) ? SOURCE : DESTINATION, fixture.pin);
            byte[] committedPointer = fixture.fs.bytes(fixture.pointer);
            int keyCreates = fixture.keys.counter;
            fixture.interruptAt = null;

            CloneAdoptionManager restarted = fixture.manager();
            CloneAdoptionManager.Marker remaining = restarted.readMarker(1000);
            ProxyStateStore.LoadedState state = remaining == null ? fixture.store().load()
                    : restarted.finish(remaining, DESTINATION, fixture, 1000, null).state;
            assertEquals(DESTINATION, state.instanceId);
            assertEquals(2L, state.generation);
            assertFalse(state.enabled);
            assertTrue(state.source.sameAs(DESIRED));
            assertEquals(DESTINATION, fixture.pin);
            assertNull(restarted.readMarker(1000));
            assertEquals(keyCreates, fixture.keys.counter);
            assertArrayEquals(committedPointer, fixture.fs.bytes(fixture.pointer));
        }
    }

    @Test
    public void firstDestinationAgentBootstrapRejectsSourceAndCreatesNewChannelSecrets()
            throws Exception {
        Fixture fixture = new Fixture();
        ProxyManager source = new ProxyManager(fixture.store(), fixture.store().load());
        ProxyAgentChannel sourceChannel = new ProxyAgentChannel(source);
        Map<String, Object> sourceKeys;
        try {
            sourceKeys = sourceChannel.bootstrap(agentRequest(SOURCE));
        } finally {
            sourceChannel.close();
            source.close();
        }
        CloneAdoptionManager manager = fixture.manager();
        CloneAdoptionManager.AdoptedProxy adopted = manager.finish(manager.readMarker(1000),
                DESTINATION, fixture, 1000, null);
        ProxyManager dest = new ProxyManager(adopted.store, adopted.state);
        ProxyAgentChannel channel = new ProxyAgentChannel(dest);
        try {
            try {
                channel.bootstrap(agentRequest(SOURCE));
                fail("source admitted by the adopted channel");
            } catch (ProxyManager.ProxyException failure) {
                assertEquals("instance_identity_mismatch", failure.code);
            }
            assertFalse(channel.authorizedAgentToken((String) sourceKeys.get("agentToken")));
            Map<String, Object> fresh = channel.bootstrap(agentRequest(DESTINATION));
            assertEquals(DESTINATION, fresh.get("instanceId"));
            assertNotEquals(sourceKeys.get("masterKey"), fresh.get("masterKey"));
            assertNotEquals(sourceKeys.get("agentToken"), fresh.get("agentToken"));
            assertTrue(channel.authorizedAgentToken((String) fresh.get("agentToken")));
            assertFalse(channel.authorizedAgentToken((String) sourceKeys.get("agentToken")));
        } finally {
            channel.close();
            dest.close();
        }
    }

    @Test
    public void bootstrapCoordinatorDefersProxyUntilAdoptionSucceedsAndNeverRekeysLater()
            throws Exception {
        Fixture fixture = new Fixture();
        AtomicReference<ProxyManager> publishedManager = new AtomicReference<>();
        AtomicReference<ProxyAgentChannel> publishedChannel = new AtomicReference<>();
        AtomicInteger publishCount = new AtomicInteger();
        BootstrapCoordinator coordinator = fixture.coordinator();
        try {
            coordinator.installComponents(null, null, null, null, null, null, (manager, channel) -> {
                publishCount.incrementAndGet();
                publishedManager.set(manager);
                publishedChannel.set(channel);
                return true;
            });
            assertEquals(0, publishCount.get());
            assertNull(publishedManager.get());

            BootstrapCoordinator.Response wrongDest = coordinator.reconcile(reconcileBody(SOURCE, EPOCH));
            assertEquals(409, wrongDest.status);
            assertEquals("instance_identity_mismatch", wrongDest.body.get("errorCode"));
            assertEquals(0, publishCount.get());
            assertTrue(fixture.markerPresent);
            assertEquals(SOURCE, fixture.pin);

            BootstrapCoordinator.Response accepted = coordinator.reconcile(reconcileBody(DESTINATION, EPOCH));
            assertEquals(202, accepted.status);
            Map<String, Object> terminal = awaitTerminal(coordinator);
            assertEquals("degraded", terminal.get("state"));
            assertEquals(1, publishCount.get());
            assertFalse(fixture.markerPresent);
            assertEquals(DESTINATION, fixture.pin);

            ProxyManager manager = publishedManager.get();
            ProxyAgentChannel channel = publishedChannel.get();
            assertTrue(manager != null && channel != null);
            Map<String, Object> status = manager.status();
            assertEquals(Boolean.TRUE, status.get("ok"));
            assertEquals(Boolean.TRUE, status.get("stateReadable"));
            assertEquals(DESTINATION, status.get("instanceId"));
            assertEquals(2L, status.get("generation"));
            assertEquals(Boolean.FALSE, status.get("enabled"));
            assertEquals(Boolean.TRUE, status.get("configured"));
            assertEquals("selected", status.get("selectedNode"));
            assertEquals(Boolean.FALSE, status.get("udpAllowed"));
            assertEquals(Boolean.FALSE, status.get("allowInsecureHttp"));
            assertEquals(Boolean.FALSE, status.get("ipv6Allowed"));

            Map<String, Object> exported = manager.exportDesired();
            assertEquals(DESTINATION, exported.get("instanceId"));
            @SuppressWarnings("unchecked")
            Map<String, Object> sourceMap = (Map<String, Object>) exported.get("source");
            assertEquals(DESIRED.value, sourceMap.get("value"));
            assertEquals(DESIRED.selectedNode, sourceMap.get("selectedNode"));

            // Ordinary runtime reconcile after adoption never consults or acts on a newly planted marker.
            int rootCallsAfterAdoption = fixture.rootCalls.get();
            fixture.markerPresent = true;
            BootstrapCoordinator.Response second = coordinator.reconcile(reconcileBody(DESTINATION, EPOCH));
            assertEquals(202, second.status);
            awaitTerminal(coordinator);
            assertEquals(rootCallsAfterAdoption, fixture.rootCalls.get());
            assertEquals(1, publishCount.get());
        } finally {
            coordinator.close();
            if (publishedChannel.get() != null) publishedChannel.get().close();
            if (publishedManager.get() != null) publishedManager.get().close();
        }
    }

    @Test
    public void ordinaryBootstrapWithoutMarkerRejectsSourcePinSourceStateAndPendingAdoptJournal()
            throws Exception {
        // Case 1: copied source bootstrap pin without marker -> 409 immediately, proxy never constructed.
        Fixture copiedPin = new Fixture();
        copiedPin.markerPresent = false;
        AtomicInteger publishCount = new AtomicInteger();
        BootstrapCoordinator pinCoordinator = copiedPin.coordinator();
        try {
            pinCoordinator.installComponents(null, null, null, null, null, null, (m, c) -> {
                publishCount.incrementAndGet();
                return true;
            });
            BootstrapCoordinator.Response rejected = pinCoordinator.reconcile(reconcileBody(DESTINATION, EPOCH));
            assertEquals(409, rejected.status);
            assertEquals("instance_identity_mismatch", rejected.body.get("errorCode"));
            assertEquals(0, publishCount.get());
        } finally {
            pinCoordinator.close();
        }

        // Case 2: bootstrap pin absent, source proxy state present without marker -> fails closed.
        Fixture noPinSourceProxy = new Fixture();
        noPinSourceProxy.markerPresent = false;
        noPinSourceProxy.pin = null;
        byte[] oldPointer = noPinSourceProxy.fs.bytes(noPinSourceProxy.pointer);
        BootstrapCoordinator proxyCoordinator = noPinSourceProxy.coordinator();
        try {
            proxyCoordinator.installComponents(null, null, null, null, null, null, (m, c) -> {
                publishCount.incrementAndGet();
                return true;
            });
            assertEquals(202, proxyCoordinator.reconcile(reconcileBody(DESTINATION, EPOCH)).status);
            Map<String, Object> terminal = awaitTerminal(proxyCoordinator);
            assertEquals("failed", terminal.get("state"));
            assertEquals("instance_identity_mismatch", terminal.get("errorCode"));
            assertEquals(0, publishCount.get());
            assertNull(noPinSourceProxy.pin);
            assertArrayEquals(oldPointer, noPinSourceProxy.fs.bytes(noPinSourceProxy.pointer));
        } finally {
            proxyCoordinator.close();
        }

        // Case 3: unfinished clone adoption pending.json without marker -> clone_adoption_required,
        // proxy never published, pin never written, and later staging exact marker completes cleanly.
        Fixture orphanAdopt = new Fixture();
        orphanAdopt.pin = null;
        orphanAdopt.fs.failPointContains = "before:replace:" + orphanAdopt.pointer;
        try {
            orphanAdopt.store().adoptClone(orphanAdopt.manager().readMarker(1000));
            fail("expected state_commit_failed");
        } catch (ProxyStateStore.StateException expected) {
            assertEquals("state_commit_failed", expected.code);
        }
        orphanAdopt.fs.failPointContains = null;
        orphanAdopt.markerPresent = false;
        AtomicReference<ProxyManager> adoptedManager = new AtomicReference<>();
        AtomicReference<ProxyAgentChannel> adoptedChannel = new AtomicReference<>();
        BootstrapCoordinator orphanCoordinator = orphanAdopt.coordinator();
        try {
            orphanCoordinator.installComponents(null, null, null, null, null, null, (m, c) -> {
                publishCount.incrementAndGet();
                adoptedManager.set(m);
                adoptedChannel.set(c);
                return true;
            });
            assertEquals(202, orphanCoordinator.reconcile(reconcileBody(DESTINATION, EPOCH)).status);
            Map<String, Object> failed = awaitTerminal(orphanCoordinator);
            assertEquals("failed", failed.get("state"));
            assertEquals("clone_adoption_required", failed.get("errorCode"));
            assertEquals(0, publishCount.get());
            assertNull(orphanAdopt.pin);

            orphanAdopt.markerPresent = true;
            assertEquals(202, orphanCoordinator.reconcile(reconcileBody(DESTINATION, EPOCH)).status);
            Map<String, Object> resumed = awaitTerminal(orphanCoordinator);
            assertEquals("degraded", resumed.get("state"));
            assertEquals(1, publishCount.get());
            assertEquals(DESTINATION, orphanAdopt.pin);
            assertFalse(orphanAdopt.markerPresent);
            assertEquals(DESTINATION, adoptedManager.get().status().get("instanceId"));
        } finally {
            orphanCoordinator.close();
            if (adoptedChannel.get() != null) adoptedChannel.get().close();
            if (adoptedManager.get() != null) adoptedManager.get().close();
        }
    }

    @Test
    public void coordinatorRetriesAdoptionAfterCrashBoundaryAndSharesConcurrentReconcile()
            throws Exception {
        Fixture fixture = new Fixture();
        fixture.interruptAt = "before-unlink";
        AtomicReference<ProxyManager> publishedManager = new AtomicReference<>();
        AtomicReference<ProxyAgentChannel> publishedChannel = new AtomicReference<>();
        AtomicInteger publishCount = new AtomicInteger();
        BootstrapCoordinator coordinator = fixture.coordinator();
        try {
            coordinator.installComponents(null, null, null, null, null, null, (m, c) -> {
                publishCount.incrementAndGet();
                publishedManager.set(m);
                publishedChannel.set(c);
                return true;
            });
            assertEquals(202, coordinator.reconcile(reconcileBody(DESTINATION, EPOCH)).status);
            Map<String, Object> failed = awaitTerminal(coordinator);
            assertEquals("failed", failed.get("state"));
            assertEquals("clone_adoption_unavailable", failed.get("errorCode"));
            assertEquals(0, publishCount.get());
            assertTrue(fixture.markerPresent);
            assertEquals(DESTINATION, fixture.pin);
            int keyCounterAfterFirstCommit = fixture.keys.counter;

            // Block second attempt inside marker unlink to exercise concurrent reconcile requests.
            fixture.interruptAt = null;
            CountDownLatch enteredUnlink = new CountDownLatch(1);
            CountDownLatch allowUnlink = new CountDownLatch(1);
            fixture.beforeUnlinkHook = () -> {
                enteredUnlink.countDown();
                try {
                    assertTrue(allowUnlink.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            };
            BootstrapCoordinator.Response retry = coordinator.reconcile(reconcileBody(DESTINATION, EPOCH));
            assertEquals(202, retry.status);
            assertTrue(enteredUnlink.await(5, TimeUnit.SECONDS));

            BootstrapCoordinator.Response duplicate = coordinator.reconcile(reconcileBody(DESTINATION, EPOCH));
            assertEquals(202, duplicate.status);
            assertEquals(retry.body.get("generation"), duplicate.body.get("generation"));
            BootstrapCoordinator.Response conflictEpoch = coordinator.reconcile(
                    reconcileBody(DESTINATION, OTHER_EPOCH));
            assertEquals(409, conflictEpoch.status);
            assertEquals("bootstrap_generation_conflict", conflictEpoch.body.get("errorCode"));
            BootstrapCoordinator.Response conflictInstance = coordinator.reconcile(
                    reconcileBody(OTHER, EPOCH));
            assertEquals(409, conflictInstance.status);
            assertEquals("bootstrap_generation_conflict", conflictInstance.body.get("errorCode"));

            allowUnlink.countDown();
            Map<String, Object> done = awaitTerminal(coordinator);
            assertEquals("degraded", done.get("state"));
            assertEquals(1, publishCount.get());
            assertFalse(fixture.markerPresent);
            assertEquals(keyCounterAfterFirstCommit, fixture.keys.counter);
            assertEquals(DESTINATION, publishedManager.get().status().get("instanceId"));
        } finally {
            coordinator.close();
            if (publishedChannel.get() != null) publishedChannel.get().close();
            if (publishedManager.get() != null) publishedManager.get().close();
        }
    }

    @Test
    public void destroyedPublisherClosesAdoptedManagerAndChannel() throws Exception {
        Fixture fixture = new Fixture();
        AtomicReference<ProxyManager> rejectedManager = new AtomicReference<>();
        AtomicReference<ProxyAgentChannel> rejectedChannel = new AtomicReference<>();
        BootstrapCoordinator coordinator = fixture.coordinator();
        try {
            coordinator.installComponents(null, null, null, null, null, null, (manager, channel) -> {
                rejectedManager.set(manager);
                rejectedChannel.set(channel);
                return false;
            });
            assertEquals(202, coordinator.reconcile(reconcileBody(DESTINATION, EPOCH)).status);
            awaitTerminal(coordinator);
            assertTrue(rejectedManager.get() != null && rejectedChannel.get() != null);
            assertEquals(Boolean.FALSE, rejectedManager.get().status().get("stateReadable"));
        } finally {
            coordinator.close();
        }
    }

    private static String reconcileBody(String instanceId, String epoch) {
        return "{\"schema\":\"" + BootstrapCoordinator.SCHEMA
                + "\",\"instanceId\":\"" + instanceId
                + "\",\"runtimeEpoch\":\"" + epoch
                + "\",\"timeoutMs\":10000}";
    }

    private static Map<String, Object> awaitTerminal(BootstrapCoordinator coordinator)
            throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            Map<String, Object> status = coordinator.status(null).body;
            Object state = status.get("state");
            if ("ready".equals(state) || "degraded".equals(state) || "failed".equals(state)) {
                return status;
            }
            Thread.sleep(10L);
        }
        fail("bootstrap coordinator did not reach terminal state: " + coordinator.status(null).body);
        return null;
    }

    private static Map<String, Object> agentRequest(String instance) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("instanceId", instance);
        result.put("runtimeEpoch", "runtime-epoch");
        return result;
    }

    private static String markerOutput(String json, String statPrefix) {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        return "present\n" + statPrefix + bytes.length + "\n"
                + Base64.getEncoder().encodeToString(bytes) + "\n";
    }

    private static Map<String, Object> ok(String output) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", true);
        result.put("stdout", output);
        return result;
    }

    private static Map<String, Object> error(String code) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ok", false);
        result.put("errorCode", code);
        return result;
    }

    private static void expect(String code, Action action) throws Exception {
        try {
            action.run();
            fail("expected " + code);
        } catch (CloneAdoptionManager.AdoptionFailure failure) {
            assertEquals(code, failure.code);
        }
    }

    private interface Action {
        void run() throws Exception;
    }

    private static final class Fixture implements CloneAdoptionManager.PinnedIdentity {
        final File noBackup = new File("/fixture/no-backup");
        final File root = new File(new File(noBackup, ProxyStateStore.ROOT_DIRECTORY),
                ProxyStateStore.VERSION_DIRECTORY);
        final File pointer = new File(root, ProxyStateStore.ACTIVE_NAME);
        final ProxyStateStoreTest.FakeFilesystem fs = new ProxyStateStoreTest.FakeFilesystem();
        final ProxyStateStoreTest.FakeKeys keys = new ProxyStateStoreTest.FakeKeys();
        final AtomicInteger rootCalls = new AtomicInteger();
        boolean markerPresent = true;
        String markerMetadata = "1:42:0:0:600:1:";
        String pin = SOURCE;
        String interruptAt;
        Runnable beforeUnlinkHook;

        Fixture() throws Exception {
            fs.putDirectory(new File("/fixture"), 0700, fs.ownerUid());
            fs.putDirectory(noBackup, 0700, fs.ownerUid());
            ProxyStateStore store = store();
            store.bindInstance(SOURCE);
            store.update(SOURCE, false, DESIRED);
        }

        ProxyStateStore store() {
            return new ProxyStateStore(noBackup, null, fs, keys);
        }

        CloneAdoptionManager manager() {
            return new CloneAdoptionManager(this::store, this::handleRoot);
        }

        BootstrapCoordinator coordinator() {
            return new BootstrapCoordinator(
                    manager(),
                    this,
                    adopted -> adopted == null
                            ? new ProxyManager(store(), null)
                            : new ProxyManager(adopted.store, adopted.state),
                    System::currentTimeMillis,
                    timeoutMs -> null,
                    (deadline, cancellation) -> BootstrapCoordinator.ComponentStatus.ready());
        }

        private Map<String, Object> handleRoot(String command, int timeout,
                RootHelper.ConnectionHandle connection) {
            rootCalls.incrementAndGet();
            if (!markerPresent) return ok("absent\n");
            if (command.contains("rm -- \"$f\";")) {
                if (beforeUnlinkHook != null) beforeUnlinkHook.run();
                if ("before-unlink".equals(interruptAt)) return error("rootd_unavailable");
                assertEquals(DESTINATION, pin);
                markerPresent = false;
                if ("after-unlink".equals(interruptAt)) return error("rootd_unavailable");
                return ok("removed\n");
            }
            return ok(markerOutput(MARKER, markerMetadata));
        }

        @Override public String read() { return pin; }

        @Override public void commit(String instanceId) throws BootstrapCoordinator.IdentityFailure {
            if ("before-pin".equals(interruptAt)) throw new BootstrapCoordinator.IdentityFailure("bootstrap_identity_invalid");
            pin = instanceId;
            if ("after-pin".equals(interruptAt)) throw new BootstrapCoordinator.IdentityFailure("bootstrap_identity_invalid");
        }
    }
}
