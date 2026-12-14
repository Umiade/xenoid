#!/usr/bin/env python3
"""Runtime-free contracts for ownership, crash ordering and clone identity."""
from __future__ import annotations

import ast
import os
import stat
import json
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import config, snapshots
from xenoid.device_identity import DeviceIdentityStore, generate_stable_target, stable_identity_digest
from xenoid.google_services import GoogleBindingStore
from xenoid.location import LocationStateStore
from xenoid.operation_lock import instance_operation_lock
from xenoid.storage import CANONICAL_DATA_SIZE_BYTES, StorageStateStore, backup_image_name

DATA_UUID = "11111111-1111-4111-8111-111111111111"
ROOT_UUID = "22222222-2222-4222-8222-222222222222"
BACKUP_UUID = "33333333-3333-4333-8333-333333333333"
CONTAINER_ID = "c" * 64
VOLUME = "xenoid-snapshots"
SOURCE_STATE = "original app records"


class Lab:
    def __init__(self):
        self.volumes = {}
        self.by_path = {}
        self.guests = {}
        self.images = {}
        self.captures = {}
        self.staging = {}
        self.snapshots = {}
        self.events = []
        self.extra_attachments = []
        self.failures = set()
        self.converge_results = []
        self.backups = {}

    def volume(self, name, labels):
        # Nontrivial quoting is required; the helper receives argv, not eval.
        mount = f"/engine/test ' data/volumes/{name}/_data"
        value = {"Name": name, "Driver": "local", "Mountpoint": mount, "Labels": dict(labels)}
        self.volumes.setdefault(name, value)
        self.by_path[mount] = name
        return self.volumes[name]

    def completed(self, success=True, *, stdout="", stderr=""):
        return subprocess.CompletedProcess([], 0 if success else 1, stdout, stderr)

    def command(self, argv, **kwargs):
        for i, _ in enumerate(argv):
            if argv[i:i + 2] == ["volume", "create"]:
                labels = dict(item.split("=", 1) for item in argv[i + 3:-1:2])
                self.volume(argv[-1], labels)
                return self.completed()
        raise AssertionError("unexpected direct command")

    def shell(self, command, **kwargs):
        argv = shlex.split(command)
        if argv[:6] != ["exec", "timeout", "--kill-after=5s", "900s", "/bin/sh", "-c"]:
            raise AssertionError("unexpected privilege boundary")
        action, params = argv[-2], json.loads(argv[-1])
        self.events.append((action, params["owner"], params["op"]))
        if (action, "before") in self.failures:
            self.failures.remove((action, "before"))
            return self.completed(False)
        output = self.perform(action, params)
        if (action, "after") in self.failures:
            self.failures.remove((action, "after"))
            return self.completed(False)
        return self.completed(stdout=json.dumps(output))

    def perform(self, action, opts):
        owner, op = opts["owner"], opts["op"]
        snap = (owner, opts.get("name"))
        source = self.by_path.get(opts.get("source"))
        target = self.by_path.get(opts.get("target"))
        if action == "barrier":
            return {}
        if action in ("capture", "copy-clone") and source is not None:
            assert not any(record.running for record in self.guests.values() if record.volume == source)
            assert self.images[source]["uuid"] == opts["sourceUuid"]
        if action == "capture":
            self.captures.setdefault(op, self.images[source].copy())
        elif action == "publish":
            image = self.captures.pop(op, None)
            if image is not None:
                self.snapshots[snap] = (op, image)
            capture, image = self.snapshots[snap]
            assert capture == op
            return {"instanceId": owner, "operationId": op, "filesystemUuid": image["uuid"],
                    "sha256": "e" * 64, "logicalSizeBytes": CANONICAL_DATA_SIZE_BYTES, "allocatedBytes": 4096}
        elif action in ("stage-restore", "copy-clone"):
            if source is None:
                capture, image = self.snapshots[snap]
                assert capture == opts["captureId"] and opts["sha256"] == "e" * 64
            else:
                image = self.images[source]
            self.staging.setdefault((target, op), {"staged": image.copy(), "old": None})
        elif action == "activate-restore":
            assert not any(record.running for record in self.guests.values() if record.volume == target)
            stage = self.staging[target, op]
            if stage["old"] is None:
                stage["old"] = self.images[target]
                self.images[target] = dict(stage["staged"], uuid=opts["targetUuid"])
        elif action == "verify-restore":
            stage = self.staging[target, op]
            assert stage["old"] is not None and self.images[target]["data"] == stage["staged"]["data"]
        elif action == "rollback-restore":
            assert not any(record.running for record in self.guests.values() if record.volume == target)
            stage = self.staging.get((target, op))
            if stage and stage["old"] is not None:
                self.images[target] = stage["old"]
                stage["old"] = None
        elif action == "install-clone":
            stage = self.staging[target, op]
            image = dict(stage["staged"], uuid=opts["targetUuid"], token_generation=None,
                         sentinel_instance=None, rotate_identity=opts["rotate"])
            assert self.images.setdefault(target, image) == image
        elif action == "discard-import":
            self.staging.pop((target, op), None)
        elif action == "delete":
            asset = self.snapshots.get(snap)
            if asset is not None:
                assert asset[0] == opts["captureId"] and asset[1]["uuid"] == opts["sourceUuid"]
                del self.snapshots[snap]
        elif action == "prune-backup":
            key = (source, opts["backup"])
            asset = self.backups.get(key)
            if asset is None:
                return {"allocatedBytes": 0}
            assert asset["uuid"] == opts["targetUuid"] and asset["size"] == opts["backupSize"]
            del self.backups[key]
            return {"allocatedBytes": 4096}
        else:
            raise AssertionError(f"unexpected helper action {action}")
        return {}


def platform(lab):
    class Runtime:
        def __init__(self, ctx, cfg, lease):
            self.context, self.cfg, self.lease = ctx, cfg, lease

        def instance_operation_lock(self):
            return instance_operation_lock(self.context.state_root)

        def docker_base_cmd(self):
            return ["docker", "--context", "test"]

        def docker_env(self):
            return {}

        def effective_docker_context(self):
            return "test"

        def docker_endpoint_host(self):
            return "unix:///var/run/docker.sock"

        def google_runtime_spec(self, *args, **kwargs):
            return None

        def _inspect_docker_object(self, kind, name, **kwargs):
            if kind == "volume":
                return lab.volumes.get(name), lab.completed(False, stderr="No such volume")
            guest = lab.guests.get(name)
            if guest is None:
                return None, lab.completed(False, stderr="No such container")
            return {"Id": guest.container_id, "Name": "/" + name,
                    "Config": {"Labels": guest.labels}, "State": {"Running": guest.running},
                    "Mounts": [{"Name": guest.volume, "Destination": "/data", "Type": "volume"}]}, lab.completed()

        def _container_has_lease_owner(self, record):
            return record["Config"]["Labels"] == self.lease.owner_labels

        def _volume_attachments(self, volume):
            return ([(guest.container_id[:12], name) for name, guest in lab.guests.items() if guest.volume == volume]
                    + lab.extra_attachments), {"ok": True}

        def quiesce_owned_container(self, *, expected_container_id):
            guest = lab.guests[self.lease.container_name]
            assert guest.container_id == expected_container_id and guest.running
            lab.events.append(("sync-and-stop", self.context.instance_id, expected_container_id))
            guest.running = False
            return {"ok": True, "containerId": expected_container_id}

        def ensure_volume(self):
            volume = lab.volume(self.lease.volume_name, self.lease.owner_labels)
            return {"ok": True, "volume": volume}

        def _engine_host_shell(self, script, *, timeout):
            return lab.shell(script, timeout=timeout)

        def _run_storage_image_action(self, action, *, expected_uuid, transaction_id, expected_rootfs_uuid):
            assert action == "preserve" and lab.images[self.lease.volume_name]["uuid"] == expected_uuid
            return {"ok": True, **geometry(expected_uuid, expected_rootfs_uuid)}

        def storage_status(self):
            state = StorageStateStore(self.context, self.lease).load()
            asset = lab.images.get(self.lease.volume_name)
            return {"ok": bool(state and asset and state["state"] == "committed" and state["filesystemUuid"] == asset["uuid"])}

    return Runtime


def geometry(data_uuid=DATA_UUID, rootfs_uuid=ROOT_UUID):
    return {"filesystemUuid": data_uuid, "logicalSizeBytes": CANONICAL_DATA_SIZE_BYTES,
            "filesystemSizeBytes": CANONICAL_DATA_SIZE_BYTES, "allocatedBytes": 4096,
            "rootfsFilesystemUuid": rootfs_uuid, "rootfsSourceSha256": "a" * 64, "rootfsSizeBytes": 1024}


class SnapshotContract(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()
        self.tmp = tempfile.TemporaryDirectory(prefix="xenoid-snapshots-test-")
        self.addCleanup(self.tmp.cleanup)
        temp = Path(self.tmp.name).resolve()
        project = temp / "project"
        (project / "src" / "xenoid").mkdir(parents=True)
        (project / "runtime" / "engine").mkdir(parents=True)
        (project / "runtime" / "engine" / "xenoid-snapshot-helper.sh").symlink_to(
            ROOT / "runtime" / "engine" / "xenoid-snapshot-helper.sh"
        )
        self.state = temp / "state"
        self.addCleanup(patch.stopall)
        patch.object(config, "_port_available", return_value=True).start()
        patch.object(snapshots, "run", self.lab.command).start()
        self.source = platform(self.lab)(*config.initialize_instance(
            "source", project_root=project, state_home=self.state,
            overrides={"google_services_provider": "none", "google_services_release": "none"}, env={},
        ))
        self.store = snapshots.SnapshotStore(self.source, self.state)
        storage = StorageStateStore(self.source.context, self.source.lease)
        storage.commit(storage.pending("fresh", filesystem_uuid=DATA_UUID), geometry())
        location = LocationStateStore(self.source.context.state_root, self.source.cfg.network_dns_servers)
        location.save(dict(location.load(), pending=None))
        google = GoogleBindingStore(self.source.context, self.source.lease)
        google.commit(google.pending(None, "fresh"))
        self.source.ensure_volume()
        self.lab.images[self.source.lease.volume_name] = {"uuid": DATA_UUID, "data": SOURCE_STATE,
                                                         "token_generation": 1, "sentinel_instance": self.source.context.instance_id}
        self.guest = SimpleNamespace(running=True, container_id=CONTAINER_ID, labels=self.source.lease.owner_labels,
                                     volume=self.source.lease.volume_name)
        self.lab.guests[self.source.lease.container_name] = self.guest
        self.lab_executor_patch()

    def lab_executor_patch(self):
        lab = self.lab

        class Executor:
            def __init__(self, manager):
                self.manager = manager

            def run(self, *, skip_build):
                assert skip_build
                snapshots.SnapshotStore.assert_runtime_mutation_allowed(self.manager)
                volume = self.manager.lease.volume_name
                lab.events.append(("accepted-up", self.manager.context.instance_id, lab.images[volume]["data"]))
                lab.guests[self.manager.lease.container_name].running = True
                return {"ok": lab.converge_results.pop(0) if lab.converge_results else True}

        patch.object(snapshots, "ConvergenceExecutor", Executor).start()

    def destination(self, name):
        return type(self.source)(*config.resolve_instance(name, project_root=self.source.context.project_root,
                                                          state_home=self.state, migrate_legacy=False))

    def assert_error(self, code, method, *args, **kwargs):
        with self.assertRaises(snapshots.SnapshotError) as caught:
            method(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_copy_failure_resumes_source_and_retries_same_operation(self):
        self.lab.failures.add(("capture", "after"))
        self.assert_error("snapshot_engine_operation_failed", self.store.create, "baseline")
        self.assertTrue(self.guest.running)
        self.assertEqual(self.store.list()["snapshots"], [])
        saved_op, = self.lab.captures
        self.assert_error("snapshot_recovery_required", snapshots.SnapshotStore.assert_runtime_mutation_allowed, self.source)
        self.assert_error("snapshot_recovery_required", self.store.create, "another")
        created = self.store.create("baseline")
        self.assertEqual(created["operationId"], saved_op)
        self.assertEqual([row["name"] for row in self.store.list()["snapshots"]], ["baseline"])
        self.assertTrue(self.guest.running)
        snapshots.SnapshotStore.assert_runtime_mutation_allowed(self.source)
        self.assertNotIn("identity", created)
        self.assertEqual([event[0] for event in self.lab.events], [
            "sync-and-stop", "capture", "barrier", "accepted-up",
            "sync-and-stop", "capture", "barrier", "accepted-up", "publish",
        ])

    def test_restore_rolls_back_old_bytes_and_identity_after_failed_live_acceptance(self):
        self.store.create("checkpoint")
        device = DeviceIdentityStore(self.source.context)
        saved = device.load()
        new_identity = generate_stable_target(saved["stable"])
        device.save(dict(saved, stable=new_identity))
        self.lab.images[self.source.lease.volume_name]["data"] = "changed app records"
        self.lab.converge_results.extend((False, True))
        self.assert_error("snapshot_runtime_resume_failed", self.store.restore, "checkpoint")
        self.assertEqual(device.load()["stable"], new_identity)
        self.assertEqual(self.lab.images[self.source.lease.volume_name]["data"], "changed app records")
        self.assertTrue(self.guest.running)
        self.assertEqual(self.lab.staging, {})
        snapshots.SnapshotStore.assert_runtime_mutation_allowed(self.source)
        self.assertEqual([event[2] for event in self.lab.events if event[0] == "accepted-up"][-2:],
                         [SOURCE_STATE, "changed app records"])

    def test_restore_reply_loss_keeps_old_image_until_verified(self):
        self.guest.running = False
        self.store.create("checkpoint")
        self.lab.images[self.source.lease.volume_name]["data"] = "before restore"
        self.lab.failures.add(("activate-restore", "after"))
        self.assert_error("snapshot_engine_operation_failed", self.store.restore, "checkpoint")
        self.assertFalse(self.guest.running)
        self.assertEqual(self.lab.images[self.source.lease.volume_name]["data"], "before restore")
        self.assertTrue(self.store.restore("checkpoint")["restored"])
        self.assertEqual(self.lab.images[self.source.lease.volume_name]["data"], SOURCE_STATE)
        self.assertTrue(self.guest.running)
        self.assertEqual([event[0] for event in self.lab.events][-3:], ["accepted-up", "verify-restore", "discard-import"])

    def test_resume_failure_keeps_copy_journal_and_reuses_fixed_operation(self):
        self.lab.converge_results.extend((False, True))
        self.assert_error("snapshot_runtime_resume_failed", self.store.create, "recover")
        journal = json.loads(self.store.journal.read_bytes())
        self.assertEqual(journal["phase"], "copied")
        self.assert_error("snapshot_recovery_required", snapshots.SnapshotStore.assert_runtime_mutation_allowed, self.source)
        result = self.store.create("recover")
        self.assertEqual(result["operationId"], journal["operationId"])
        self.assertEqual([event[0] for event in self.lab.events].count("capture"), 1)
        self.assertTrue(self.guest.running)

    def test_rollback_failure_retains_old_image_and_blocks_unrelated_mutation(self):
        self.store.create("recover")
        self.lab.images[self.source.lease.volume_name]["data"] = "original before failure"
        self.lab.converge_results.append(False)
        self.lab.failures.add(("rollback-restore", "before"))
        self.assert_error("snapshot_rollback_failed", self.store.restore, "recover")
        self.assertFalse(self.guest.running)
        self.assertEqual(len(self.lab.staging), 1)
        self.assert_error("snapshot_recovery_required", snapshots.SnapshotStore.assert_runtime_mutation_allowed, self.source)
        self.assert_error("snapshot_restore_failed", self.store.restore, "recover")
        self.assertEqual(self.lab.images[self.source.lease.volume_name]["data"], "original before failure")
        self.assertTrue(self.guest.running)
        snapshots.SnapshotStore.assert_runtime_mutation_allowed(self.source)

    def test_host_records_reject_symlinks_hardlinks_and_writable_metadata(self):
        self.store.create("safe")
        original = self.store.directory / "safe.json"
        outside = self.source.context.state_root / "outside.json"
        outside.write_bytes(original.read_bytes())
        outside.chmod(0o600)
        original.unlink()
        original.symlink_to(outside)
        self.assert_error("snapshot_state_permissions", self.store.delete, "safe")
        original.unlink()
        os.link(outside, original)
        self.assert_error("snapshot_state_permissions", self.store.restore, "safe")
        original.unlink()
        original.write_bytes(outside.read_bytes())
        original.chmod(0o622)
        self.assert_error("snapshot_state_permissions", self.store.list)
        self.assertEqual(len(self.lab.snapshots), 1)

    def test_list_is_observational_and_paths_fail_before_engine_use(self):
        self.assertEqual(self.store.list()["snapshots"], [])
        self.assertFalse((self.source.context.state_root / "operation.lock").exists())
        for name in ("../escape", "/absolute", "a/b", "a\n", ".", "n" * 64):
            for method in (self.store.create, self.store.delete, self.store.restore):
                self.assert_error("invalid_snapshot_name", method, name)
            self.assert_error("invalid_snapshot_name", self.store.clone, "destination", name)
        self.assertEqual(self.lab.events, [])
        displaced = self.source.context.state_root / "outside"
        displaced.mkdir(mode=0o700)
        self.store.directory.symlink_to(displaced, target_is_directory=True)
        self.assert_error("snapshot_state_permissions", self.store.create, "baseline")
        self.assertEqual(list(displaced.iterdir()), [])

    def test_rejects_foreign_volume_attachment_and_unsafe_engine_path(self):
        self.lab.extra_attachments.append(("0" * 12, "unowned"))
        self.assert_error("snapshot_volume_in_use", self.store.create, "trial")
        self.lab.extra_attachments.clear()
        self.lab.volume(VOLUME, {"other.owner": "other"})
        self.assert_error("snapshot_ownership_mismatch", self.store.create, "trial")
        self.assertTrue(self.guest.running)
        self.assertEqual(self.lab.events, [])
        self.lab.volumes[VOLUME]["Labels"] = dict(snapshots._VOLUME_LABELS)
        self.lab.volumes[VOLUME]["Mountpoint"] = f"/engine/../{VOLUME}/_data"
        self.assert_error("snapshot_engine_path_invalid", self.store.create, "trial")
        self.assertEqual(self.lab.events, [])

    def test_retention_only_removes_authenticated_oldest_records(self):
        self.guest.running = False
        for i in range(7):
            self.store.create(f"checkpoint-{i}")
        older = self.store.directory / "checkpoint-0.json"
        original = older.read_bytes()
        foreign = json.loads(original)
        foreign["instanceId"] = "99999999-9999-4999-8999-999999999999"
        older.write_text(json.dumps(foreign))
        self.assert_error("snapshot_ownership_mismatch", self.store.prune)
        self.assertEqual(len(self.lab.snapshots), 7)
        older.write_bytes(original)
        self.lab.failures.add(("delete", "after"))
        self.assert_error("snapshot_engine_operation_failed", self.store.prune)
        result = self.store.prune()
        self.assertEqual(result["kept"], 5)
        self.assertEqual(result["deleted"], ["checkpoint-0", "checkpoint-1"])
        self.assertEqual({record["name"] for record in self.store.list()["snapshots"]},
                         {f"checkpoint-{i}" for i in range(2, 7)})
        self.assertFalse(self.store.delete("checkpoint-0")["deleted"])
        self.assert_error("invalid_snapshot_retention", self.store.prune, True)

    def test_legacy_prune_only_removes_the_ledger_owned_backup(self):
        storage = self.store.storage
        observed = storage.load()
        owned = backup_image_name(observed["transactionId"])
        storage.save(dict(observed, source="legacy", legacyVolume="xenoid-data", legacyFilesystemUuid=DATA_UUID,
                          backupImage=owned, backupFilesystemUuid=BACKUP_UUID, backupSizeBytes=32768))
        other = backup_image_name("b" * 32)
        self.lab.backups[self.source.lease.volume_name, owned] = {"uuid": BACKUP_UUID, "size": 32768}
        self.lab.backups[self.source.lease.volume_name, other] = {"uuid": BACKUP_UUID, "size": 32768}
        self.assertEqual(self.store.prune_backups()["reclaimedAllocatedBytes"], 4096)
        self.assertEqual(storage.load()["backupImage"], "")
        self.assertEqual(set(self.lab.backups), {(self.source.lease.volume_name, other)})
        self.assertTrue(self.guest.running)

    def test_data_clone_pins_identity_across_copy_failure_and_first_up(self):
        self.lab.failures.add(("install-clone", "after"))
        self.assert_error("snapshot_engine_operation_failed", self.store.clone, "destination")
        target = self.destination("destination")
        self.assertTrue(self.guest.running)
        self.assert_error("snapshot_clone_recovery_required", snapshots.SnapshotStore.assert_runtime_mutation_allowed,
                          target, allow_clone_identity=True)
        result = self.store.clone("destination")
        self.assertEqual(result["newInstanceId"], target.context.instance_id)
        self.assertTrue(result["regenerateOnFirstUp"])
        self.assertNotEqual(target.lease.host_adb_port, self.source.lease.host_adb_port)
        self.assertNotEqual(target.lease.host_daemon_port, self.source.lease.host_daemon_port)
        self.assertNotEqual(target.lease.volume_name, self.source.lease.volume_name)
        dest_data = self.lab.images[target.lease.volume_name]
        self.assertEqual(dest_data["data"], SOURCE_STATE)
        self.assertNotEqual(dest_data["uuid"], DATA_UUID)
        self.assertIsNone(dest_data["token_generation"])
        self.assertEqual(self.lab.images[self.source.lease.volume_name]["token_generation"], 1)
        self.assertEqual([name for name, _, _ in self.lab.events].count("sync-and-stop"), 1)
        self.assertEqual(GoogleBindingStore(target.context, target.lease).load()["transactionId"], target.lease.transaction_id)
        target_store = snapshots.SnapshotStore(target)
        source_identity = self.store.device.load()["stable"]
        identity = target_store.device.load()
        self.assertNotEqual(source_identity, identity["stable"])
        rotate_to = generate_stable_target(identity["stable"])
        events = []
        v3 = None

        def converge():
            snapshots.SnapshotStore.assert_runtime_mutation_allowed(target)
            events.append("converged")
            return {"ok": True}

        def regenerate(operation_id):
            nonlocal v3
            self.assertEqual(operation_id, result["operationId"])
            events.append("rotated")
            target_store.device.save(dict(identity, stable=rotate_to))
            v3 = {"phase": "committed", "transactionId": operation_id,
                  "target": {"stableDigest": stable_identity_digest(rotate_to)}}
            snapshots.SnapshotStore.record_clone_identity_commit(target, operation_id)
            v3 = None
            # A process death here loses the reply, not the durable v3 receipt.
            raise RuntimeError("lost v3 reply")

        with patch.object(snapshots.RegenerationJournal, "load", lambda _: v3):
            with self.assertRaisesRegex(RuntimeError, "lost v3 reply"):
                target_store.complete_clone_identity(converge, regenerate)
            recovered = target_store.complete_clone_identity(converge, regenerate)
            self.assertTrue(recovered["ok"])
            self.assertIsNone(target_store.complete_clone_identity(converge, regenerate))
        snapshots.SnapshotStore.assert_runtime_mutation_allowed(target)
        self.assertEqual(events, ["converged", "rotated", "converged"])
        self.assertEqual(target_store.device.load()["stable"], rotate_to)

    def test_clone_from_snapshot_does_not_stop_source_and_keeps_identity_only_explicitly(self):
        self.store.create("base")
        self.lab.images[self.source.lease.volume_name]["data"] = "current rather than snapshot"
        self.lab.events.clear()
        result = self.store.clone("preserved", "base", keep_device_identity=True)
        target = self.destination("preserved")
        self.assertEqual(self.lab.images[target.lease.volume_name]["data"], SOURCE_STATE)
        self.assertEqual(DeviceIdentityStore(target.context).load()["stable"], self.store.device.load()["stable"])
        self.assertFalse(self.lab.images[target.lease.volume_name]["rotate_identity"])
        self.assertIsNone(self.lab.images[target.lease.volume_name]["token_generation"])
        self.assertFalse(result["regenerateOnFirstUp"])
        self.assertTrue(self.guest.running)
        self.assertNotIn("sync-and-stop", [event[0] for event in self.lab.events])
        snapshots.SnapshotStore.assert_runtime_mutation_allowed(target)


class HelperContract(unittest.TestCase):
    def setUp(self):
        text = (ROOT / "runtime" / "engine" / "xenoid-snapshot-helper.sh").read_text()
        source = text.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]
        module = ast.parse(source)
        # Run the real helper functions but not its process entrypoint.
        module.body = [node for node in module.body if not isinstance(node, (ast.Try, ast.Expr))]
        self.helper = {}
        exec(compile(module, "snapshot-helper", "exec"), self.helper)

    def test_helper_rejects_special_files_hardlinks_and_wrong_ownership(self):
        check = self.helper["verify_file"]
        unsafe = self.helper["Unsafe"]
        for mode, links, uid in ((stat.S_IFIFO | 0o600, 1, 0), (stat.S_IFREG | 0o600, 2, 0),
                                  (stat.S_IFREG | 0o600, 1, 1), (stat.S_IFREG | 0o622, 1, 0)):
            with self.assertRaises(unsafe):
                check(SimpleNamespace(st_mode=mode, st_nlink=links, st_uid=uid), True)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "sensitive").write_text("must not be overwritten")
            (root / "copy.img").symlink_to(root / "sensitive")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(OSError):
                    self.helper["unlink"](fd, "copy.img")
            finally:
                os.close(fd)
            self.assertEqual((root / "sensitive").read_text(), "must not be overwritten")

    def test_real_copy_pins_descriptors_cleans_part_and_detects_source_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / "original"
            original.write_bytes(b"consumer app data")
            source = os.open(original, os.O_RDWR)
            target = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            real_verify = self.helper["verify_file"]

            def verify(info, private):
                self.assertEqual(info.st_uid, os.getuid())
                real_verify(SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_nlink=info.st_nlink), private)

            def copying(argv, *, pass_fds, **kwargs):
                self.assertEqual(argv[:4], ["cp", "--sparse=always", "--reflink=auto", "--"])
                src, dst = pass_fds
                self.assertEqual(argv[4:], [f"/proc/self/fd/{src}", f"/proc/self/fd/{dst}"])
                os.write(dst, os.pread(src, 100, 0))
                os.pwrite(src, b"changed app state", 0)
                return SimpleNamespace(returncode=0)

            try:
                with patch.dict(self.helper, verify_file=verify), patch.object(subprocess, "run", copying):
                    with self.assertRaises(self.helper["Unsafe"]):
                        self.helper["copy"](source, target)
                self.assertFalse((root / "copy.img").exists())
                self.assertFalse((root / "copy.part").exists())
            finally:
                os.close(source)
                os.close(target)

    def test_prepared_copy_resumes_uuid_change_without_revalidating_changed_hash(self):
        calls = []
        state = {"record": None, "uuid": DATA_UUID, "failed": False}

        from contextlib import contextmanager

        @contextmanager
        def pinned_file(*args, **kwargs):
            yield 99

        def command(argv, fd, **kwargs):
            if argv[0] == "blkid":
                return (state["uuid"] + "\n").encode()
            self.assertEqual(argv[:2], ["tune2fs", "-U"])
            state["uuid"] = argv[2]
            if not state["failed"]:
                state["failed"] = True
                raise OSError("lost uuid change reply")
            return b""

        def ext4(fd, expected):
            self.assertEqual(state["uuid"], expected)

        def hashed(fd):
            calls.append("hash")
            return "e" * 64

        overrides = {"file": pinned_file, "ident": lambda fd: [1, 2], "ext4": ext4,
                     "digest": hashed, "repair_copy": lambda fd: None, "scrub_copy": lambda *a, **k: None,
                     "clone_marker": lambda *a, **k: None,
                     "exists": lambda fd, name: state["record"] is not None,
                     "read_record": lambda fd, name: state["record"],
                     "write_record": lambda fd, name, value: state.update(record=value),
                     "command": command}
        with patch.dict(self.helper, overrides), patch.object(os, "fsync", lambda fd: None):
            with self.assertRaisesRegex(OSError, "lost uuid change reply"):
                self.helper["prepare_copy"](1, DATA_UUID, ROOT_UUID, "e" * 64, rotate=True)
            self.helper["prepare_copy"](1, DATA_UUID, ROOT_UUID, "e" * 64, rotate=True)
        self.assertEqual(calls, ["hash"])
        self.assertEqual(state["record"], {"prepared": [1, 2]})


    def test_adoption_marker_refuses_guest_symlink_before_reading_or_writing(self):
        events = []

        def inode(fd, path):
            if path.endswith('clone-adoption-v1.json'):
                return b'Inode: 11   Type: symlink    Mode:  0777\nUser: 0 Group: 0\nLinks: 1\n'
            return b'Inode: 10   Type: directory    Mode:  0700\nUser: 0 Group: 0\n'

        with patch.dict(self.helper, inode_stat=inode, command=lambda *a, **k: events.append(a)):
            with self.assertRaises(self.helper["Unsafe"]):
                self.helper["clone_marker"](1, {"sourceInstanceId": DATA_UUID})
        self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
