"""Offline /data checkpoints owned by the instance lease, not by Android.

The adapter uses RuntimeManager's instance lock, immutable Docker inspections,
quiesce hook, engine-host shell and storage builder. It never mounts Android
filesystems on the operator host, exports a credential, or boots a runtime by
bypassing ConvergenceExecutor. A failed mutation is retried with the same
arguments; the private journal pins its operation and all engine-side names.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import stat
import tempfile
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional, Union

from .config import (
    InstanceError,
    _INIT_RUNTIME_OVERRIDE_FIELDS,
    _allocate_lease_locked,
    _clone_config_overrides,
    _context,
    _read_registry,
    _registry_lock,
    _write_instance_transaction,
    load_config,
    new_instance_config,
    resolve_instance,
    validate_instance_name,
)
from .convergence import ConvergenceExecutor, ConvergenceJournal
from .device_identity import DeviceIdentityStore, RegenerationJournal, stable_identity_digest
from .google_services import GoogleBindingStore, GoogleServicesError, binding_matches
from .location import LocationError, LocationStateStore
from .storage import CANONICAL_DATA_SIZE_BYTES, StorageError, StorageStateStore
from .util import run

SNAPSHOT_SCHEMA = "dev.xenoid.snapshot/v1"
_OPERATION_SCHEMA = "dev.xenoid.snapshot-operation/v1"
_CLONE_SCHEMA = "dev.xenoid.clone-identity-intent/v1"
_OPERATION_FILE = "snapshot-operation.json"
_CLONE_FILE = "clone-identity-intent.json"
_SNAPSHOT_VOLUME = "xenoid-snapshots"
_VOLUME_LABELS = {"dev.xenoid.owner": "xenoid", "dev.xenoid.snapshot-schema": "1"}
_MAX_RECORD = 256 * 1024
_MAX_SNAPSHOTS = 128
_MAX_SCAN = 4 * _MAX_SNAPSHOTS
_MAX_DESCRIPTION = 512
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_OP = re.compile(r"[0-9a-f]{32}")
_HASH = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")
_CONTAINER_ID = re.compile(r"[0-9a-f]{12,64}")
_LEGACY_BACKUP = re.compile(r"xenoid-data\.img\.pre-legacy-[0-9a-f]{32}")
_FILE_FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_RUNTIME_CAPABILITIES: ContextVar[frozenset[str]] = ContextVar(
    "xenoid_snapshot_runtime_capabilities", default=frozenset(),
)
_RECORD_KEYS = frozenset({"schema", "name", "description", "createdAt", "instanceId",
                          "operationId", "filesystemUuid", "logicalSizeBytes", "allocatedBytes",
                          "sha256", "countryCode", "identity"})
_PUBLIC_RECORD_KEYS = ("schema", "name", "description", "createdAt", "instanceId", "operationId",
                       "logicalSizeBytes", "allocatedBytes", "countryCode")
_OP_KEYS = frozenset({"schema", "instanceId", "operationId", "kind", "phase", "name"})
_LIFECYCLE = frozenset({"wasRunning", "containerId", "storage", "identity"})
_OP_FIELDS = {
    "create": (frozenset({"capturing", "copied", "resumed"}), _LIFECYCLE | {"description", "createdAt"}),
    "restore": (frozenset({"staging", "swapping", "converging", "rollback", "resume-original", "accepted"}),
                _LIFECYCLE | {"captureId"}),
    "delete": (frozenset({"deleting"}), frozenset({"captureId", "filesystemUuid", "sha256"})),
    "clone": (frozenset({"preparing", "capturing", "copied", "resumed", "installed", "committed"}),
              _LIFECYCLE | {"sourceSnapshot", "captureId", "targetId", "targetUuid", "targetRootfsUuid",
                            "keepIdentity", "overrides"}),
    "prune-backup": (frozenset({"deleting"}), frozenset({"storage"})),
}


class SnapshotError(InstanceError):
    """A stable, redacted snapshot error suitable for CLI and service adapters."""


def _require(condition: Any, code: str = "snapshot_state_invalid") -> None:
    if not condition:
        raise SnapshotError(code, code.replace("_", " "))


def _matches(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _name(value: Any) -> str:
    _require(_matches(value, _NAME), "invalid_snapshot_name")
    return value


def _description(value: Any) -> str:
    _require(isinstance(value, str) and len(value) <= _MAX_DESCRIPTION
             and (not value or value.isprintable()), "invalid_snapshot_description")
    _require(len(value.encode("utf-8")) <= _MAX_DESCRIPTION, "invalid_snapshot_description")
    return value


def _number(value: Any, high: int) -> bool:
    return type(value) is int and 0 <= value <= high


def _ok(result: Any) -> bool:
    return isinstance(result, Mapping) and result.get("ok") is True


def _json(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                       separators=(",", ":")) + "\n").encode("ascii")


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    _require(len(value) == len(pairs))
    return value


def _dir(path: Path, *, private: bool = True, missing: bool = False) -> bool:
    try:
        fd = os.open(path, _DIR_FLAGS)
    except FileNotFoundError:
        if missing:
            return False
        raise SnapshotError("snapshot_state_permissions", "private snapshot directory is missing") from None
    except OSError:
        raise SnapshotError("snapshot_state_permissions", "private snapshot directory is unsafe") from None
    try:
        info = os.fstat(fd)
        _require(info.st_uid == os.getuid()
                 and (stat.S_IMODE(info.st_mode) == 0o700 if private else info.st_mode & 0o022 == 0),
                 "snapshot_state_permissions")
    finally:
        os.close(fd)
    return True


def _sync_dir(path: Path) -> None:
    fd = os.open(path, _DIR_FLAGS)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stat_file(info: os.stat_result) -> None:
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
             and stat.S_IMODE(info.st_mode) == 0o600, "snapshot_state_permissions")


def _file_exists(path: Path) -> bool:
    try:
        _stat_file(path.lstat())
    except FileNotFoundError:
        return False
    return True


def _read(path: Path) -> Optional[dict[str, Any]]:
    try:
        fd = os.open(path, os.O_RDONLY | _FILE_FLAGS)
    except FileNotFoundError:
        return None
    except OSError:
        raise SnapshotError("snapshot_state_permissions", "private snapshot file is unsafe") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _stat_file(info)
        _require(0 < info.st_size <= _MAX_RECORD)
        raw = stream.read(_MAX_RECORD + 1)
    _require(len(raw) == info.st_size)
    try:
        value = json.loads(raw, object_pairs_hook=_object)
    except (UnicodeError, ValueError, RecursionError):
        raise SnapshotError("snapshot_state_invalid", "invalid private snapshot data") from None
    _require(isinstance(value, dict))
    return value


def _write(path: Path, record: Mapping[str, Any]) -> None:
    _file_exists(path)
    payload = _json(record)
    _require(len(payload) <= _MAX_RECORD)
    fd, tmp = tempfile.mkstemp(prefix=".snapshot-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        _sync_dir(path.parent)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _remove(path: Path) -> None:
    if _file_exists(path):
        path.unlink()
        _sync_dir(path.parent)


def _public(record: Mapping[str, Any]) -> dict[str, Any]:
    return {key: record[key] for key in _PUBLIC_RECORD_KEYS}


class SnapshotStore:
    """Create, restore, delete and clone data-bearing snapshots of one instance.

    `manager` owns the selected engine and current config/lease; `state_home`,
    if provided, must be that lease's existing operator registry. Mutators
    use the same per-instance lock as up. Only list is a read-only operation.
    """

    def __init__(self, manager: Any, state_home: Optional[Union[str, Path]] = None):
        self.manager = manager
        self.context = manager.context
        self.lease = manager.lease
        self.state_home = getattr(
            self.context, "registry_root", self.context.state_root.parent.parent
        )
        if state_home is not None:
            _require(Path(state_home).expanduser().resolve() == self.state_home,
                     "snapshot_state_permissions")
        _require(_matches(self.context.instance_id, _UUID)
                 and self.lease.instance_id == self.context.instance_id
                 and self.lease.state == "committed"
                 and self.context.state_root == self.state_home / "instances" / self.context.instance_id,
                 "snapshot_ownership_mismatch")
        self.root = self.context.state_root
        self.directory = self.root / "snapshots"
        self.journal = self.root / _OPERATION_FILE
        self.storage = StorageStateStore(self.context, self.lease)
        self.device = DeviceIdentityStore(self.context)
        self.location = LocationStateStore(self.root, self.manager.cfg.network_dns_servers)
        self.google = GoogleBindingStore(self.context, self.lease)

    def _safe_root(self) -> None:
        _dir(self.state_home)
        _dir(self.root.parent, private=False)
        _dir(self.root)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self._safe_root()
        with self.manager.instance_operation_lock():
            self._safe_root()
            try:
                yield
            except OSError:
                raise SnapshotError("snapshot_io_failed", "private snapshot I/O failed") from None
            except (GoogleServicesError, LocationError, StorageError) as exc:
                raise SnapshotError(exc.code, exc.code.replace("_", " ")) from None

    @contextmanager
    def _runtime_capability(self) -> Iterator[None]:
        cap = _RUNTIME_CAPABILITIES.set(_RUNTIME_CAPABILITIES.get() | {self.context.instance_id})
        try:
            yield
        finally:
            _RUNTIME_CAPABILITIES.reset(cap)

    @staticmethod
    def has_clone_identity_intent(manager: Any) -> bool:
        """Observe marker presence without creating directories or reading secrets."""
        return os.path.lexists(manager.context.state_root / _CLONE_FILE)


    @staticmethod
    def assert_runtime_mutation_allowed(manager: Any, *, allow_clone_identity: bool = False) -> None:
        """Fail closed before independent lifecycle mutation; no effects on status.

        Up's clone-aware adapter can pass `allow_clone_identity=True` to admit
        a ready intent, never an import. Snapshot-owned convergence uses its
        internal, instance-specific capability under the same operation lock.
        """
        context = manager.context
        if context.instance_id in _RUNTIME_CAPABILITIES.get():
            return
        if not os.path.lexists(context.state_root / _OPERATION_FILE) and not os.path.lexists(
            context.state_root / _CLONE_FILE
        ):
            return
        store = SnapshotStore(manager)
        store._safe_root()
        _require(store._operation() is None, "snapshot_recovery_required")
        intent = store._clone_intent()
        _require(intent is None or (allow_clone_identity and intent["phase"] != "importing"),
                 "snapshot_clone_recovery_required")

    def _engine(self, action: str, operation_id: str, **options: Any) -> dict[str, Any]:
        helper = self.context.project_root / "runtime" / "engine" / "xenoid-snapshot-helper.sh"
        try:
            with helper.open("r", encoding="ascii") as stream:
                script = stream.read(65537)
            _require(0 < len(script) <= 65536, "snapshot_helper_unavailable")
            payload = _json({"owner": self.context.instance_id, "op": operation_id, **options}).decode("ascii").strip()
            _require(len(payload) <= 4096, "snapshot_engine_path_invalid")
            endpoint = self.manager.docker_endpoint_host()
            _require(not endpoint.startswith(("tcp://", "http://", "https://")), "snapshot_engine_unavailable")
            command = shlex.join(["timeout", "--kill-after=5s", "900s", "/bin/sh", "-c", script,
                                 "xenoid-snapshot", action, payload])
            result = self.manager._engine_host_shell("exec " + command, timeout=910)
            _require(result.returncode == 0 and 0 < len(result.stdout) <= 1024,
                     "snapshot_engine_operation_failed")
            response = json.loads(result.stdout, object_pairs_hook=_object)
            _require(isinstance(response, dict), "snapshot_engine_operation_failed")
            return response
        except (ValueError, OSError):
            raise SnapshotError("snapshot_engine_operation_failed", "engine snapshot operation failed") from None

    @staticmethod
    def _mountpoint(record: Any, volume: str, labels: Mapping[str, str]) -> str:
        _require(isinstance(record, dict) and record.get("Name") == volume
                 and record.get("Driver") == "local" and record.get("Options") in (None, {})
                 and record.get("Labels") == labels, "snapshot_ownership_mismatch")
        path = record.get("Mountpoint")
        _require(isinstance(path, str) and 0 < len(path) <= 1024 and path.startswith("/"),
                 "snapshot_engine_path_invalid")
        parts = path.split("/")[1:]
        _require(parts[-2:] == [volume, "_data"] and all(
            part not in ("", ".", "..") and part.isprintable() for part in parts
        ), "snapshot_engine_path_invalid")
        return path

    def _data_volume(self, key: str = "source") -> dict[str, str]:
        name = self.lease.volume_name
        volume, _ = self.manager._inspect_docker_object("volume", name, timeout=15)
        return {key: self._mountpoint(volume, name, self.lease.owner_labels), key + "Volume": name}

    def _snapshot_volume(self, *, create: bool = False) -> str:
        volume, probe = self.manager._inspect_docker_object("volume", _SNAPSHOT_VOLUME, timeout=15)
        if volume is None and create:
            _require("no such volume" in probe.stderr.lower(), "snapshot_engine_unavailable")
            command = [*self.manager.docker_base_cmd(), "volume", "create"]
            for key, value in sorted(_VOLUME_LABELS.items()):
                command.extend(("--label", f"{key}={value}"))
            result = run([*command, _SNAPSHOT_VOLUME], env=self.manager.docker_env(), timeout=30)
            _require(result.returncode == 0, "snapshot_engine_operation_failed")
            volume, _ = self.manager._inspect_docker_object("volume", _SNAPSHOT_VOLUME, timeout=15)
        return self._mountpoint(volume, _SNAPSHOT_VOLUME, _VOLUME_LABELS)

    def _runtime(self) -> tuple[Optional[str], bool]:
        container, probe = self.manager._inspect_docker_object(
            "container", self.lease.container_name, timeout=15,
        )
        if container is None:
            missing = str(probe.stderr or "").lower()
            _require("no such container" in missing or "no such object" in missing,
                     "snapshot_engine_unavailable")
            return None, False
        _require(bool(container) and self.manager._container_has_lease_owner(container),
                 "snapshot_ownership_mismatch")
        mounts = container.get("Mounts")
        _require(isinstance(mounts, list) and any(
            isinstance(mount, dict) and mount.get("Type") == "volume"
            and mount.get("Name") == self.lease.volume_name and mount.get("Destination") == "/data"
            for mount in mounts
        ), "snapshot_ownership_mismatch")
        state = container.get("State")
        container_id = container.get("Id")
        _require(_matches(container_id, _HASH) and isinstance(state, dict)
                 and type(state.get("Running")) is bool and not state.get("Paused")
                 and not state.get("Restarting") and not state.get("Dead"), "snapshot_runtime_unsafe")
        return container_id, state["Running"]

    def _check_attachments(self, expected: Optional[str]) -> None:
        attached, _ = self.manager._volume_attachments(self.lease.volume_name)
        _require(attached is not None, "snapshot_engine_unavailable")
        _require(len(attached) == (0 if expected is None else 1), "snapshot_volume_in_use")
        if expected is not None:
            attached_id, attached_name = attached[0]
            _require(_matches(attached_id, _CONTAINER_ID)
                     and expected.startswith(attached_id) and attached_name == self.lease.container_name,
                     "snapshot_volume_in_use")

    def _offline(self, expected: Optional[str], *, stop: bool = True) -> None:
        container_id, running = self._runtime()
        _require(container_id == expected, "snapshot_ownership_mismatch")
        self._check_attachments(container_id)
        if running and stop:
            result = self.manager.quiesce_owned_container(expected_container_id=expected)
            _require(_ok(result) and result.get("containerId") == expected, "snapshot_quiesce_failed")
        _require(self._runtime() == (expected, False), "snapshot_quiesce_failed")
        self._check_attachments(expected)

    def _settled(self) -> None:
        _require(self._clone_intent() is None, "snapshot_clone_recovery_required")
        _require(ConvergenceJournal.for_manager(self.manager).load() is None
                 and RegenerationJournal(self.context).load() is None,
                 "snapshot_runtime_transaction_pending")

    def _committed_storage(self) -> dict[str, Any]:
        raw = _read(self.storage.path)
        _require(raw is not None, "snapshot_storage_not_committed")
        state = self.storage.validate(raw)
        _require(state["state"] == "committed" and state["observedLogicalSizeBytes"] == CANONICAL_DATA_SIZE_BYTES
                 and state["observedFilesystemSizeBytes"] == CANONICAL_DATA_SIZE_BYTES,
                 "snapshot_storage_not_committed")
        return state

    def _validate_identity(self, identity: Any) -> dict[str, Any]:
        _require(isinstance(identity, dict) and set(identity) == {"device", "location", "google"})
        device = self.device.validate(identity["device"])
        location = self.location._validate_state(identity["location"])
        google = self.google.validate(identity["google"])
        _require(location["instanceId"] == self.context.instance_id and google["state"] == "committed",
                 "snapshot_ownership_mismatch")
        _require(device["pending"] is None and device["pendingStable"] is None and location["pending"] is None,
                 "snapshot_runtime_transaction_pending")
        return {"device": device, "location": location, "google": google}

    def _identity(self) -> dict[str, Any]:
        return self._validate_identity({
            "device": _read(self.device.path), "location": _read(self.location.path), "google": _read(self.google.path),
        })

    @staticmethod
    def _binding_matches(manager: Any, identity: Mapping[str, Any]) -> None:
        spec = manager.google_runtime_spec("snapshot", require_assets=False)
        _require(binding_matches(identity["google"], spec), "snapshot_google_binding_mismatch")

    def _lifecycle(self) -> dict[str, Any]:
        state = self._committed_storage()
        container_id, running = self._runtime()
        identity = self._identity()
        self._binding_matches(self.manager, identity)
        self._check_attachments(container_id)
        return {"wasRunning": running, "containerId": container_id, "storage": state, "identity": identity}

    def _record(self, name: str) -> Optional[dict[str, Any]]:
        if not _dir(self.directory, missing=True):
            return None
        record = _read(self.directory / (name + ".json"))
        if record is None:
            return None
        _require(set(record) == _RECORD_KEYS and record["schema"] == SNAPSHOT_SCHEMA
                 and record["name"] == name and _matches(record["createdAt"], _TIMESTAMP)
                 and _matches(record["filesystemUuid"], _UUID) and _matches(record["sha256"], _HASH)
                 and _matches(record["operationId"], _OP)
                 and type(record["logicalSizeBytes"]) is int and record["logicalSizeBytes"] == CANONICAL_DATA_SIZE_BYTES
                 and _number(record["allocatedBytes"], CANONICAL_DATA_SIZE_BYTES * 2))
        _require(record["instanceId"] == self.context.instance_id, "snapshot_ownership_mismatch")
        _description(record["description"])
        record["identity"] = self._validate_identity(record["identity"])
        _require(record["countryCode"] == record["identity"]["location"]["desiredCountry"])
        return record

    def _records(self) -> list[dict[str, Any]]:
        if not _dir(self.directory, missing=True):
            return []
        records: list[dict[str, Any]] = []
        with os.scandir(self.directory) as entries:
            for index, entry in enumerate(entries):
                _require(index < _MAX_SCAN, "snapshot_limit_reached")
                if not entry.name.endswith(".json") or not _matches(entry.name[:-5], _NAME):
                    continue
                _require(len(records) < _MAX_SNAPSHOTS, "snapshot_limit_reached")
                record = self._record(entry.name[:-5])
                if record is not None:
                    records.append(record)
        return sorted(records, key=lambda row: (row["createdAt"], row["name"]), reverse=True)

    def _operation(self) -> Optional[dict[str, Any]]:
        state = _read(self.journal)
        if state is None:
            return None
        kind = state.get("kind")
        _require(isinstance(kind, str) and kind in _OP_FIELDS)
        phases, fields = _OP_FIELDS[kind]
        _require(set(state) == _OP_KEYS | fields and state["schema"] == _OPERATION_SCHEMA
                 and state["instanceId"] == self.context.instance_id and _matches(state["operationId"], _OP)
                 and isinstance(state["phase"], str) and state["phase"] in phases)
        if kind == "clone":
            _require(isinstance(state["name"], str))
            validate_instance_name(state["name"])
            _require(state["name"] != self.context.instance_name and _matches(state["targetId"], _UUID)
                     and state["targetId"] != self.context.instance_id and _matches(state["targetUuid"], _UUID)
                     and _matches(state["targetRootfsUuid"], _UUID) and type(state["keepIdentity"]) is bool
                     and isinstance(state["overrides"], dict)
                     and set(state["overrides"]) <= _INIT_RUNTIME_OVERRIDE_FIELDS)
            _require(state["sourceSnapshot"] is None or _matches(state["sourceSnapshot"], _NAME))
        else:
            _name(state["name"])
        if "captureId" in state:
            _require((kind == "clone" and state["sourceSnapshot"] is None and state["captureId"] == "")
                     or _matches(state["captureId"], _OP))
        if "storage" in state:
            _require(self.storage.validate(state["storage"])["state"] == "committed")
        if "identity" in state:
            self._validate_identity(state["identity"])
            _require(type(state["wasRunning"]) is bool and (
                _matches(state["containerId"], _HASH) or (state["containerId"] is None and not state["wasRunning"])
            ))
        if kind == "create":
            _description(state["description"])
            _require(_matches(state["createdAt"], _TIMESTAMP))
        if kind == "delete":
            _require(_matches(state["filesystemUuid"], _UUID) and _matches(state["sha256"], _HASH))
        return state

    def _resume(self, kind: str, name: str) -> Optional[dict[str, Any]]:
        state = self._operation()
        _require(state is None or (state["kind"], state["name"]) == (kind, name),
                 "snapshot_recovery_required")
        return state

    def _begin(self, kind: str, name: str, phase: str, **fields: Any) -> dict[str, Any]:
        state = {"schema": _OPERATION_SCHEMA, "instanceId": self.context.instance_id,
                 "operationId": secrets.token_hex(16), "kind": kind, "phase": phase, "name": name, **fields}
        _write(self.journal, state)
        return state

    def _advance(self, state: dict[str, Any], phase: str) -> None:
        next_state = {**state, "phase": phase}
        _write(self.journal, next_state)
        state["phase"] = phase

    def _converge(self) -> None:
        with self._runtime_capability():
            result = ConvergenceExecutor(self.manager).run(skip_build=True)
        _require(_ok(result) and self._runtime()[1], "snapshot_runtime_resume_failed")

    def _resume_original(self, state: Mapping[str, Any]) -> None:
        if state["wasRunning"]:
            # Synchronize with a helper that may still be unwinding following
            # a lost engine reply before allowing Android to reopen /data.
            self._engine("barrier", state["operationId"], **self._data_volume())
            self._converge()

    def _copy_quiesced(self, state: dict[str, Any], action: str, **options: Any) -> None:
        if state["phase"] == "capturing":
            try:
                self._offline(state["containerId"])
                _require(self._committed_storage()["filesystemUuid"] == state["storage"]["filesystemUuid"],
                         "snapshot_ownership_mismatch")
                self._engine(action, state["operationId"], **self._data_volume(), **options)
                self._advance(state, "copied")
            finally:
                self._resume_original(state)
            self._advance(state, "resumed")
        elif state["phase"] == "copied":
            self._resume_original(state)
            self._advance(state, "resumed")

    def _result(self, operation_id: Optional[str] = None, **fields: Any) -> dict[str, Any]:
        result = {"ok": True, "schema": SNAPSHOT_SCHEMA, "instanceId": self.context.instance_id, **fields}
        if operation_id is not None:
            result["operationId"] = operation_id
        return result

    def create(self, name: str, description: str = "") -> dict[str, Any]:
        name, description = _name(name), _description(description)
        with self._locked():
            state = self._resume("create", name)
            record = self._record(name)
            if state is None:
                _require(record is None, "snapshot_already_exists")
                _require(len(self._records()) < _MAX_SNAPSHOTS, "snapshot_limit_reached")
                self._settled()
                if not _dir(self.directory, missing=True):
                    self.directory.mkdir(mode=0o700)
                    _sync_dir(self.root)
                state = self._begin("create", name, "capturing", **self._lifecycle(), description=description,
                                    createdAt=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
            _require(state["description"] == description, "snapshot_recovery_required")
            op = state["operationId"]
            if record is None:
                options = {"snapshots": self._snapshot_volume(create=True), "name": name,
                           "sourceUuid": state["storage"]["filesystemUuid"]}
                self._copy_quiesced(state, "capture", **options)
                geometry = self._engine("publish", op, **options)
                _require(set(geometry) == {"instanceId", "operationId", "filesystemUuid", "sha256",
                                          "logicalSizeBytes", "allocatedBytes"}
                         and geometry["instanceId"] == self.context.instance_id and geometry["operationId"] == op
                         and geometry["filesystemUuid"] == options["sourceUuid"]
                         and geometry["logicalSizeBytes"] == CANONICAL_DATA_SIZE_BYTES
                         and _matches(geometry["sha256"], _HASH)
                         and _number(geometry["allocatedBytes"], CANONICAL_DATA_SIZE_BYTES * 2),
                         "snapshot_engine_operation_failed")
                record = {**geometry, "schema": SNAPSHOT_SCHEMA, "name": name,
                          "description": description, "createdAt": state["createdAt"], "identity": state["identity"],
                          "countryCode": state["identity"]["location"]["desiredCountry"]}
                _write(self.directory / (name + ".json"), record)
            _require(record["operationId"] == op and state["phase"] == "resumed", "snapshot_ownership_mismatch")
            _remove(self.journal)
            return self._result(op, **{k: v for k, v in _public(record).items() if k != "operationId"})

    def list(self) -> dict[str, Any]:
        self._safe_root()
        try:
            return self._result(snapshots=[_public(record) for record in self._records()])
        except (GoogleServicesError, LocationError, StorageError) as exc:
            raise SnapshotError(exc.code, exc.code.replace("_", " ")) from None

    def _asset(self, record: Mapping[str, Any]) -> dict[str, Any]:
        return {"snapshots": self._snapshot_volume(), "name": record["name"], "captureId": record["operationId"],
                "sourceUuid": record["filesystemUuid"], "sha256": record["sha256"]}

    def _restore_identity(self, identity: Mapping[str, Any]) -> None:
        for store, key in ((self.device, "device"), (self.location, "location"), (self.google, "google")):
            value = _read(store.path)
            if value != identity[key]:
                store.save(identity[key])

    def _restore_rollback(self, state: dict[str, Any], volume: dict[str, str]) -> None:
        op = state["operationId"]
        if state["phase"] == "rollback":
            # Convergence may have recreated the owned container while
            # validating the restore. Reinspect that lease, never a name alone.
            current, _ = self._runtime()
            self._offline(current)
            self._engine("rollback-restore", op, **volume, targetUuid=state["storage"]["filesystemUuid"])
            self._restore_identity(state["identity"])
            # No journal was live on entry and no independent convergence can
            # cross this operation lock/receipt. Discard only the failed plan.
            ConvergenceJournal.for_manager(self.manager).clear()
            self._advance(state, "resume-original")
        self._resume_original(state)
        _require(_ok(self.manager.storage_status()), "snapshot_rollback_failed")
        self._engine("discard-import", op, **volume)
        _remove(self.journal)

    def restore(self, snapshot_id: str) -> dict[str, Any]:
        name = _name(snapshot_id)
        with self._locked():
            state = self._resume("restore", name)
            record = self._record(name)
            _require(record is not None, "snapshot_not_found")
            volume = self._data_volume("target")
            if state is None:
                self._settled()
                self._binding_matches(self.manager, record["identity"])
                state = self._begin("restore", name, "staging", **self._lifecycle(), captureId=record["operationId"])
            _require(state["captureId"] == record["operationId"], "snapshot_ownership_mismatch")
            op, data_uuid = state["operationId"], state["storage"]["filesystemUuid"]
            if state["phase"] in {"rollback", "resume-original"}:
                self._restore_rollback(state, volume)
                raise SnapshotError("snapshot_restore_failed", "restore failed; original data was recovered")
            try:
                if state["phase"] == "accepted":
                    self._converge()
                    _require(_ok(self.manager.storage_status())
                             and self.device.load()["stable"] == record["identity"]["device"]["stable"],
                             "snapshot_restore_unverified")
                if state["phase"] == "staging":
                    self._engine("stage-restore", op, **self._asset(record), **volume, targetUuid=data_uuid)
                    self._advance(state, "swapping")
                if state["phase"] == "swapping":
                    self._offline(state["containerId"])
                    self._engine("activate-restore", op, **volume, targetUuid=data_uuid)
                    self._restore_identity(record["identity"])
                    self._advance(state, "converging")
                if state["phase"] == "converging":
                    self._converge()
                    _require(self._committed_storage()["filesystemUuid"] == data_uuid
                             and _ok(self.manager.storage_status())
                             and self.device.load()["stable"] == record["identity"]["device"]["stable"],
                             "snapshot_restore_unverified")
                    self._engine("verify-restore", op, **volume, targetUuid=data_uuid)
                    self._advance(state, "accepted")
            except BaseException:
                if state["phase"] == "staging":
                    # Staging never touched the original inode or its live state.
                    self._engine("discard-import", op, **volume)
                    _remove(self.journal)
                else:
                    self._advance(state, "rollback")
                    try:
                        self._restore_rollback(state, volume)
                    except (OSError, ValueError, RuntimeError):
                        raise SnapshotError("snapshot_rollback_failed", "restore rollback requires recovery") from None
                raise
            self._engine("discard-import", op, **volume)
            _remove(self.journal)
            return self._result(op, name=name, restored=True)

    def _delete(self, name: str) -> dict[str, Any]:
        state = self._resume("delete", name)
        record = self._record(name)
        if state is None:
            if record is None:
                return self._result(name=name, deleted=False)
            state = self._begin("delete", name, "deleting", captureId=record["operationId"],
                                filesystemUuid=record["filesystemUuid"], sha256=record["sha256"])
        if record is not None:
            _require(all(state[state_key] == record[record_key] for state_key, record_key in (
                ("captureId", "operationId"), ("filesystemUuid", "filesystemUuid"), ("sha256", "sha256"),
            )), "snapshot_ownership_mismatch")
        op = state["operationId"]
        self._engine("delete", op, snapshots=self._snapshot_volume(), name=name,
                     captureId=state["captureId"], sourceUuid=state["filesystemUuid"], sha256=state["sha256"])
        _remove(self.directory / (name + ".json"))
        _remove(self.journal)
        return self._result(op, name=name, deleted=True)

    def delete(self, snapshot_id: str) -> dict[str, Any]:
        name = _name(snapshot_id)
        with self._locked():
            return self._delete(name)

    def prune(self, keep: int = 5) -> dict[str, Any]:
        _require(_number(keep, _MAX_SNAPSHOTS), "invalid_snapshot_retention")
        with self._locked():
            pending = self._operation()
            _require(pending is None or pending["kind"] == "delete", "snapshot_recovery_required")
            records = self._records()  # Check every candidate before removing any.
            removed = []
            if pending is not None:
                removed.append(self._delete(pending["name"])["name"])
                records = [record for record in records if record["name"] != pending["name"]]
            for record in reversed(records[keep:]):
                removed.append(self._delete(record["name"])["name"])
            return self._result(kept=min(keep, len(records)), deleted=removed)

    def prune_backups(self) -> dict[str, Any]:
        """Prune only a legacy backup named and pinned by committed storage."""
        with self._locked():
            current = self._committed_storage()
            state = self._resume("prune-backup", "legacy")
            if state is None:
                if not current["backupImage"]:
                    return self._result(reclaimedAllocatedBytes=0)
                self._settled()
                state = self._begin("prune-backup", "legacy", "deleting", storage=current)
            pinned, op = state["storage"], state["operationId"]
            backup = pinned["backupImage"]
            _require(_matches(backup, _LEGACY_BACKUP)
                     and current["transactionId"] == pinned["transactionId"]
                     and current["filesystemUuid"] == pinned["filesystemUuid"]
                     and current["backupImage"] in ("", backup), "snapshot_ownership_mismatch")
            result = self._engine("prune-backup", op, **self._data_volume(), sourceUuid=pinned["filesystemUuid"],
                                  targetUuid=pinned["backupFilesystemUuid"],
                                  backup=backup, backupSize=pinned["backupSizeBytes"])
            reclaimed = result.get("allocatedBytes")
            _require(_number(reclaimed, CANONICAL_DATA_SIZE_BYTES * 2), "snapshot_engine_operation_failed")
            if current["backupImage"]:
                self.storage.save({**current, "backupImage": "", "backupFilesystemUuid": "", "backupSizeBytes": 0})
            _remove(self.journal)
            return self._result(op, reclaimedAllocatedBytes=reclaimed)

    def _clone_intent(self) -> Optional[dict[str, Any]]:
        value = _read(self.root / _CLONE_FILE)
        if value is None:
            return None
        _require(set(value) == {"schema", "instanceId", "sourceInstanceId", "operationId", "phase",
                                "keepIdentity", "targetStableDigest"}
                 and value["schema"] == _CLONE_SCHEMA and value["instanceId"] == self.context.instance_id
                 and _matches(value["sourceInstanceId"], _UUID) and value["sourceInstanceId"] != value["instanceId"]
                 and _matches(value["operationId"], _OP) and type(value["keepIdentity"]) is bool
                 and value["phase"] in ("importing", "ready", "regenerating", "committed")
                 and (_matches(value["targetStableDigest"], _HASH) if value["phase"] == "committed"
                      else value["targetStableDigest"] == "")
                 and (not value["keepIdentity"] or value["phase"] == "importing"))
        return value

    def _same_clone(self, intent: Mapping[str, Any], state: Mapping[str, Any]) -> bool:
        return (intent["operationId"] == state["operationId"] and intent["sourceInstanceId"] == self.context.instance_id
                and intent["keepIdentity"] == state["keepIdentity"])

    def _clone_target(self, state: Mapping[str, Any]) -> Any:
        name, target_id = state["name"], state["targetId"]
        context = _context(self.context.project_root, name, target_id, self.state_home)
        # The destination cannot be resolved/lifecycle-mutated until its
        # import blocker is durable. Use config's existing registry transaction
        # with the journal-pinned UUID rather than allocating a second lease.
        with _registry_lock(self.state_home):
            registry = _read_registry(self.state_home)
            if os.path.lexists(context.config_path):
                _file_exists(context.config_path)
                _require(load_config(context).instance_id == target_id, "snapshot_ownership_mismatch")
            else:
                _require(target_id not in registry["leases"], "snapshot_ownership_mismatch")
                _require(not context.config_path.parent.is_symlink(), "snapshot_state_permissions")
                lease = _allocate_lease_locked(registry, name, target_id, None, False)
                cfg = new_instance_config(name, target_id, {**_clone_config_overrides(self.manager.cfg), **state["overrides"]})
                if not _dir(context.state_root, missing=True):
                    context.state_root.mkdir(mode=0o700)
                    _sync_dir(context.state_root.parent)
                expected = {"schema": _CLONE_SCHEMA, "instanceId": target_id, "sourceInstanceId": self.context.instance_id,
                            "operationId": state["operationId"], "phase": "importing", "keepIdentity": state["keepIdentity"],
                            "targetStableDigest": ""}
                path = context.state_root / _CLONE_FILE
                _require(_read(path) in (None, expected), "snapshot_ownership_mismatch")
                _write(path, expected)
                _write_instance_transaction(context, cfg, lease, registry)
        resolved = resolve_instance(name, project_root=self.context.project_root, state_home=self.state_home,
                                    migrate_legacy=False)
        _require(resolved[0] == context and resolved[2].volume_name != self.lease.volume_name,
                 "snapshot_ownership_mismatch")
        target = type(self.manager)(*resolved)
        self._binding_matches(target, state["identity"])
        _require(target.effective_docker_context() == self.manager.effective_docker_context(),
                 "snapshot_clone_engine_mismatch")
        return target

    def _clone_identity(self, target: "SnapshotStore", state: Mapping[str, Any]) -> None:
        identity = state["identity"]
        if state["keepIdentity"]:
            device, location = identity["device"], identity["location"]
            target.device.save({**device, "instanceId": target.context.instance_id, "active": None})
            target.location.save({**location, "instanceId": target.context.instance_id, "active": None})
        else:
            # Config initialization owns fresh host stable/SIM factors; retain
            # only the requested country/coordinates, never its master seed.
            _require(target.device.load()["stable"] != identity["device"]["stable"], "snapshot_clone_identity_conflict")
            location, _ = target.location.set_desired(identity["location"]["desiredCountry"])
            target.location.save({**location, "gnss": identity["location"]["gnss"]})
        google = {**identity["google"], "instanceId": target.context.instance_id, "resourceTag": target.context.resource_tag,
                  "transactionId": target.lease.transaction_id}
        _require(_read(target.google.path) in (None, google), "snapshot_ownership_mismatch")
        target.google.save(google)

    def clone(
        self, new_instance_name: str, source_snapshot: Optional[str] = None, *,
        keep_device_identity: bool = False, overrides: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        _require(isinstance(new_instance_name, str) and type(keep_device_identity) is bool,
                 "invalid_snapshot_clone_request")
        name = validate_instance_name(new_instance_name)
        _require(name != self.context.instance_name, "snapshot_clone_identity_conflict")
        if source_snapshot is not None:
            _name(source_snapshot)
        _require(overrides is None or isinstance(overrides, Mapping), "invalid_snapshot_clone_request")
        updates = json.loads(_json(dict(overrides or {})))
        _require(set(updates) <= _INIT_RUNTIME_OVERRIDE_FIELDS, "invalid_snapshot_clone_request")
        with self._locked():
            state = self._resume("clone", name)
            record = self._record(source_snapshot) if source_snapshot is not None else None
            _require(source_snapshot is None or record is not None, "snapshot_not_found")
            if state is None:
                self._settled()
                lifecycle = self._lifecycle() if record is None else {
                    "wasRunning": False, "containerId": None, "storage": self._committed_storage(), "identity": record["identity"],
                }
                self._binding_matches(self.manager, lifecycle["identity"])
                # Validate policy and refuse incompatible Google identity
                # before publishing the destination allocation or stopping Android.
                target_id = str(uuid.uuid4())
                cfg = new_instance_config(name, target_id, {**_clone_config_overrides(self.manager.cfg), **updates})
                _require((cfg.google_services_provider, cfg.google_services_release) == (
                    lifecycle["identity"]["google"]["provider"], lifecycle["identity"]["google"]["release"],
                ), "snapshot_google_binding_mismatch")
                _require(not os.path.lexists(self.context.project_root / ".xenoid" / "instances" / name / "config.json"),
                         "snapshot_clone_destination_exists")
                state = self._begin("clone", name, "preparing", **lifecycle, sourceSnapshot=source_snapshot,
                                    captureId=record["operationId"] if record is not None else "", targetId=target_id,
                                    targetUuid=str(uuid.uuid4()), targetRootfsUuid=str(uuid.uuid4()),
                                    keepIdentity=keep_device_identity, overrides=updates)
            _require((state["sourceSnapshot"], state["keepIdentity"], state["overrides"]) == (
                source_snapshot, keep_device_identity, updates,
            ) and (record is None or record["operationId"] == state["captureId"]), "snapshot_recovery_required")
            target = SnapshotStore(self._clone_target(state), self.state_home)
            op = state["operationId"]
            with target._locked():
                intent = target._clone_intent()
                if state["phase"] != "committed":
                    _require(intent is not None and intent["phase"] == "importing" and self._same_clone(intent, state),
                             "snapshot_ownership_mismatch")
                    _require(_ok(target.manager.ensure_volume()), "snapshot_clone_volume_failed")
                    volume = target._data_volume("target")
                    target._offline(None, stop=False)
                    asset = self._asset(record) if record is not None else {"sourceUuid": state["storage"]["filesystemUuid"]}
                    if state["phase"] == "preparing":
                        self._advance(state, "capturing")
                    if record is None:
                        self._copy_quiesced(state, "copy-clone", **volume, **asset)
                    elif state["phase"] == "capturing":
                        self._engine("copy-clone", op, **volume, **asset)
                        self._advance(state, "resumed")
                    if state["phase"] == "resumed":
                        self._engine("install-clone", op, **volume, sourceUuid=asset["sourceUuid"], targetUuid=state["targetUuid"],
                                     destinationId=state["targetId"], rotate=not keep_device_identity,
                                     **({"sha256": asset["sha256"]} if record is not None else {}))
                        self._advance(state, "installed")
                    if state["phase"] == "installed":
                        self._clone_identity(target, state)
                        current = target.storage.load()
                        if current is None:
                            current = target.storage.pending("adopted", transaction_id=op, filesystem_uuid=state["targetUuid"])
                        _require(current["transactionId"] == op and current["filesystemUuid"] == state["targetUuid"],
                                 "snapshot_ownership_mismatch")
                        if current["state"] == "pending":
                            image = target.manager._run_storage_image_action(
                                "preserve", expected_uuid=state["targetUuid"], transaction_id=op,
                                expected_rootfs_uuid=state["targetRootfsUuid"],
                            )
                            _require(_ok(image) and image.get("filesystemUuid") == state["targetUuid"]
                                     and image.get("rootfsFilesystemUuid") == state["targetRootfsUuid"],
                                     "snapshot_clone_storage_failed")
                            target.storage.commit(current, image)
                        _require(_ok(target.manager.storage_status()), "snapshot_clone_storage_failed")
                        self._advance(state, "committed")
                self._engine("discard-import", op, **target._data_volume("target"))
                if intent is not None:
                    _require(self._same_clone(intent, state), "snapshot_ownership_mismatch")
                    if intent["phase"] == "importing":
                        if keep_device_identity:
                            _remove(target.root / _CLONE_FILE)
                        else:
                            _write(target.root / _CLONE_FILE, {**intent, "phase": "ready"})
                _remove(self.journal)
            return self._result(op, sourceSnapshot=source_snapshot, newInstance=name,
                                newInstanceId=target.context.instance_id, regenerateOnFirstUp=not keep_device_identity)

    def complete_clone_identity(
        self, converge: Callable[[], dict[str, Any]], regenerate: Callable[[str], dict[str, Any]],
    ) -> Optional[dict[str, Any]]:
        """Run pending first-up work under the lease lock, or return None.

        `converge` invokes regular up (reentrancy is scoped to this instance).
        `regenerate(operation_id)` runs the existing v3 owner with that exact
        transaction ID and records its commit before clearing the v3 journal.
        Failed callbacks keep the original intent for a safe retry.
        """
        if self.context.instance_id in _RUNTIME_CAPABILITIES.get() or not os.path.lexists(self.root / _CLONE_FILE):
            return None
        with self._locked(), self._runtime_capability():
            intent = self._clone_intent()
            if intent is None:
                return None
            _require(intent["phase"] != "importing", "snapshot_clone_recovery_required")
            path, op = self.root / _CLONE_FILE, intent["operationId"]
            journal = RegenerationJournal(self.context).load()
            _require(journal is None or journal["transactionId"] == op, "snapshot_clone_recovery_required")
            if journal is None:
                result = converge()
                if not _ok(result):
                    return result
                if intent["phase"] == "committed":
                    _require(stable_identity_digest(self.device.load()["stable"]) == intent["targetStableDigest"],
                             "snapshot_clone_identity_conflict")
                    _remove(path)
                    return {"ok": True, "schema": "dev.xenoid.device-regenerate/v3", "transactionId": op,
                            "phase": "committed", "resumed": True}
                if intent["phase"] == "ready":
                    _write(path, {**intent, "phase": "regenerating"})
            result = regenerate(op)
            if _ok(result):
                committed = self._clone_intent()
                _require(result.get("transactionId") == op and result.get("phase") == "committed"
                         and committed is not None and committed["phase"] == "committed"
                         and RegenerationJournal(self.context).load() is None, "snapshot_clone_identity_conflict")
                _remove(path)
            return result

    @staticmethod
    def record_clone_identity_commit(manager: Any, transaction_id: str) -> None:
        """Persist the accepted v3 target before its owning journal is cleared."""
        if not os.path.lexists(manager.context.state_root / _CLONE_FILE):
            return
        store = SnapshotStore(manager)
        with store._locked():
            value = store._clone_intent()
            if value is None:
                return
            state = RegenerationJournal(store.context).load()
            _require(value["phase"] in ("regenerating", "committed") and state is not None
                     and state["phase"] == "committed" and value["operationId"] == state["transactionId"] == transaction_id,
                     "snapshot_clone_identity_conflict")
            digest = state["target"]["stableDigest"]
            _require(stable_identity_digest(store.device.load()["stable"]) == digest, "snapshot_clone_identity_conflict")
            _write(store.root / _CLONE_FILE, {**value, "phase": "committed", "targetStableDigest": digest})
