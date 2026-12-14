# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from collections import OrderedDict, deque
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional, Sequence

from ..config import (
    INSTANCE_NAME_RE,
    InstanceContext,
    resolve_instance,
    validate_instance_name,
)
from .constants import (
    ACCESS_SCHEMA_VERSION,
    TOKEN_PREFIX,
    _KNOWN_SCOPES,
    _TOKEN_NAME_RE,
)


class ServiceError(RuntimeError):
    def __init__(
        self,
        code: str,
        message: Optional[str] = None,
        *,
        http_status: int = 400,
        rpc_code: int = -32602,
        data: Optional[dict[str, Any]] = None,
    ):
        self.code = code
        self.http_status = http_status
        self.rpc_code = rpc_code
        self.data = data
        super().__init__(message or code)


@dataclass(frozen=True)
class AccessGrant:
    name: str
    scopes: frozenset[str]
    instance_bindings: Mapping[str, str]
    created_at: str

    @property
    def effective_scopes(self) -> frozenset[str]:
        values = set(self.scopes)
        if values:
            values.add("read")
        if "admin" in values:
            values.add("control")
        return frozenset(values)

    def permits_scope(self, scope: str) -> bool:
        return scope in self.effective_scopes

    def permits_instance_name(self, instance_name: str) -> bool:
        return (
            self.instance_bindings.get("*") == "*"
            or instance_name in self.instance_bindings
        )

    def permits_instance(self, context: InstanceContext) -> bool:
        if self.instance_bindings.get("*") == "*":
            return True
        return hmac.compare_digest(
            self.instance_bindings.get(context.instance_name, ""),
            context.instance_id,
        )

    def public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "scopes": sorted(self.scopes),
            "instances": sorted(self.instance_bindings),
            "createdAt": self.created_at,
        }


class AccessStore:
    """Private, project-scoped bearer-token digests and instance ACLs."""

    def __init__(
        self,
        project_root: Path,
        *,
        state_home: Optional[Path] = None,
    ):
        self.project_root = Path(project_root).resolve()
        self.state_home = Path(state_home).resolve() if state_home else None
        self.root = self.project_root / ".xenoid" / "service"
        self.path = self.root / "access.json"
        self.lock_path = self.root / "access.lock"
        self._ephemeral_lock = threading.Lock()
        self._ephemeral_entries: list[tuple[str, AccessGrant]] = []

    def _ensure_root(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            info = self.root.lstat()
        except OSError as exc:
            raise ServiceError("access_store_unavailable") from exc
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.getuid()
        ):
            raise ServiceError("access_store_permissions_invalid")
        os.chmod(self.root, 0o700)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        self._ensure_root()
        flags = os.O_CREAT | os.O_RDWR
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise ServiceError("access_store_unavailable") from exc
        try:
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise ServiceError("access_store_permissions_invalid")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _entry_to_grant(entry: Mapping[str, Any]) -> AccessGrant:
        name = entry.get("name")
        digest = entry.get("digest")
        scopes = entry.get("scopes")
        bindings = entry.get("instanceBindings")
        created_at = entry.get("createdAt")
        if (
            not isinstance(name, str)
            or not _TOKEN_NAME_RE.fullmatch(name)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(scopes, list)
            or not scopes
            or any(not isinstance(value, str) or value not in _KNOWN_SCOPES for value in scopes)
            or len(set(scopes)) != len(scopes)
            or not isinstance(bindings, dict)
            or not bindings
            or not isinstance(created_at, str)
        ):
            raise ServiceError("access_store_invalid")
        if "*" in bindings:
            if bindings != {"*": "*"}:
                raise ServiceError("access_store_invalid")
        else:
            for instance, instance_id in bindings.items():
                if (
                    not isinstance(instance, str)
                    or not INSTANCE_NAME_RE.fullmatch(instance)
                    or not isinstance(instance_id, str)
                    or not re.fullmatch(
                        r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                        instance_id,
                    )
                ):
                    raise ServiceError("access_store_invalid")
        return AccessGrant(
            name=name,
            scopes=frozenset(scopes),
            instance_bindings=dict(bindings),
            created_at=created_at,
        )

    def _read_unlocked(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        flags = os.O_RDONLY
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = -1
        try:
            descriptor = os.open(self.path, flags)
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077
            ):
                raise ServiceError("access_store_permissions_invalid")
            stream = os.fdopen(descriptor, "r", encoding="utf-8")
            descriptor = -1
            with stream:
                document = json.load(stream)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ServiceError("access_store_invalid") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        if (
            not isinstance(document, dict)
            or set(document) != {"schemaVersion", "tokens"}
            or document.get("schemaVersion") != ACCESS_SCHEMA_VERSION
            or not isinstance(document.get("tokens"), list)
        ):
            raise ServiceError("access_store_invalid")
        entries = document["tokens"]
        grants = [self._entry_to_grant(entry) for entry in entries if isinstance(entry, dict)]
        if len(grants) != len(entries) or len({grant.name for grant in grants}) != len(grants):
            raise ServiceError("access_store_invalid")
        return [dict(entry) for entry in entries]

    def _write_unlocked(self, entries: list[dict[str, Any]]) -> None:
        payload = json.dumps(
            {"schemaVersion": ACCESS_SCHEMA_VERSION, "tokens": entries},
            ensure_ascii=True,
            indent=2,
            sort_keys=True,
        ) + "\n"
        fd, raw_path = tempfile.mkstemp(prefix=".access.", dir=self.root)
        temporary = Path(raw_path)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            dir_fd = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def create(
        self,
        name: str,
        *,
        scopes: list[str],
        instances: Optional[list[str]] = None,
        all_instances: bool = False,
    ) -> tuple[AccessGrant, str]:
        if not _TOKEN_NAME_RE.fullmatch(name or ""):
            raise ServiceError("access_name_invalid")
        normalized_scopes = sorted(set(scopes))
        if (
            not normalized_scopes
            or len(normalized_scopes) != len(scopes)
            or any(scope not in _KNOWN_SCOPES for scope in normalized_scopes)
        ):
            raise ServiceError("access_scopes_invalid")
        selected = list(dict.fromkeys(instances or []))
        if all_instances == bool(selected):
            raise ServiceError("access_instances_invalid")
        if all_instances:
            bindings = {"*": "*"}
        else:
            bindings: dict[str, str] = {}
            for instance in selected:
                validate_instance_name(instance)
                context, _, _ = resolve_instance(
                    instance,
                    project_root=self.project_root,
                    state_home=self.state_home,
                )
                bindings[instance] = context.instance_id
        secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        entry = {
            "name": name,
            "digest": digest,
            "scopes": normalized_scopes,
            "instanceBindings": bindings,
            "createdAt": created_at,
        }
        with self._locked():
            entries = self._read_unlocked()
            if any(item.get("name") == name for item in entries):
                raise ServiceError("access_name_conflict")
            entries.append(entry)
            entries.sort(key=lambda item: str(item.get("name")))
            self._write_unlocked(entries)
        return self._entry_to_grant(entry), secret

    def revoke(self, name: str) -> bool:
        if not _TOKEN_NAME_RE.fullmatch(name or ""):
            raise ServiceError("access_name_invalid")
        removed_persisted = False
        with self._locked():
            entries = self._read_unlocked()
            kept = [entry for entry in entries if entry.get("name") != name]
            if len(kept) != len(entries):
                self._write_unlocked(kept)
                removed_persisted = True
        removed_ephemeral = False
        with self._ephemeral_lock:
            before = len(self._ephemeral_entries)
            self._ephemeral_entries = [
                pair for pair in self._ephemeral_entries if pair[1].name != name
            ]
            removed_ephemeral = len(self._ephemeral_entries) != before
        return removed_persisted or removed_ephemeral

    def list_public(self) -> list[dict[str, Any]]:
        with self._locked():
            return [
                self._entry_to_grant(entry).public_dict()
                for entry in self._read_unlocked()
            ]

    def mint_ephemeral(
        self,
        name: str = "console-session",
        *,
        scopes: Sequence[str] = ("read", "control", "admin"),
        instances: Optional[list[str]] = None,
        all_instances: bool = True,
    ) -> tuple[AccessGrant, str]:
        if not _TOKEN_NAME_RE.fullmatch(name or ""):
            raise ServiceError("access_name_invalid")
        scope_list = list(scopes)
        normalized_scopes = sorted(set(scope_list))
        if (
            not normalized_scopes
            or len(normalized_scopes) != len(scope_list)
            or any(scope not in _KNOWN_SCOPES for scope in normalized_scopes)
        ):
            raise ServiceError("access_scopes_invalid")
        selected = list(dict.fromkeys(instances or []))
        if all_instances == bool(selected):
            raise ServiceError("access_instances_invalid")
        if all_instances:
            bindings = {"*": "*"}
        else:
            bindings = {}
            for instance in selected:
                validate_instance_name(instance)
                context, _, _ = resolve_instance(
                    instance,
                    project_root=self.project_root,
                    state_home=self.state_home,
                )
                bindings[instance] = context.instance_id
        secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
        digest = hashlib.sha256(secret.encode("ascii")).hexdigest()
        created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        grant = AccessGrant(
            name=name,
            scopes=frozenset(normalized_scopes),
            instance_bindings=bindings,
            created_at=created_at,
        )
        with self._ephemeral_lock:
            self._ephemeral_entries = [
                pair for pair in self._ephemeral_entries if pair[1].name != name
            ]
            self._ephemeral_entries.append((digest, grant))
        return grant, secret

    def has_grants(self) -> bool:
        with self._ephemeral_lock:
            if self._ephemeral_entries:
                return True
        return bool(self.list_public())

    def _cached_file_entries(self) -> list[dict[str, Any]]:
        try:
            info = os.lstat(self.path)
        except FileNotFoundError:
            with self._ephemeral_lock:
                self._cached_entries_stat = None
                self._cached_entries = []
            return []
        except OSError:
            with self._locked():
                return self._read_unlocked()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            with self._locked():
                return self._read_unlocked()
        fp = (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mode,
            info.st_uid,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
        with self._ephemeral_lock:
            if getattr(self, "_cached_entries_stat", None) == fp:
                return list(getattr(self, "_cached_entries", []))
        with self._locked():
            entries = self._read_unlocked()
            try:
                post = os.lstat(self.path)
                post_fp = (
                    post.st_dev,
                    post.st_ino,
                    post.st_size,
                    post.st_mode,
                    post.st_uid,
                    post.st_mtime_ns,
                    post.st_ctime_ns,
                )
            except OSError:
                post_fp = None
        with self._ephemeral_lock:
            if post_fp is not None:
                self._cached_entries_stat = post_fp
                self._cached_entries = list(entries)
            else:
                self._cached_entries_stat = None
                self._cached_entries = []
        return entries

    def authenticate_digest(self, candidate: Optional[str]) -> Optional[AccessGrant]:
        if (
            not isinstance(candidate, str)
            or len(candidate) != 64
            or any(ch not in "0123456789abcdef" for ch in candidate)
        ):
            return None
        entries = self._cached_file_entries()
        with self._ephemeral_lock:
            ephemeral = list(self._ephemeral_entries)
        matched: Optional[AccessGrant] = None
        for entry in entries:
            digest = entry.get("digest")
            equal = isinstance(digest, str) and hmac.compare_digest(candidate, digest)
            if equal:
                matched = self._entry_to_grant(entry)
        for digest, grant in ephemeral:
            if hmac.compare_digest(candidate, digest):
                matched = grant
        return matched

    def authenticate_token(self, secret: Optional[str]) -> Optional[AccessGrant]:
        if (
            not isinstance(secret, str)
            or not secret.startswith(TOKEN_PREFIX)
            or len(secret) > 256
            or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in secret)
        ):
            return None
        candidate = hashlib.sha256(secret.encode("ascii")).hexdigest()
        return self.authenticate_digest(candidate)

    def authenticate(self, authorization: Optional[str]) -> Optional[AccessGrant]:
        if not isinstance(authorization, str):
            return None
        scheme, separator, secret = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer":
            return None
        return self.authenticate_token(secret)


class RateLimiter:
    def __init__(
        self,
        requests_per_minute: int,
        *,
        max_principals: int = 4096,
    ):
        self.limit = requests_per_minute
        self.max_principals = max(1, max_principals)
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, principal: str) -> bool:
        now = time.monotonic()
        floor = now - 60.0
        with self._lock:
            events = self._events.pop(principal, None)
            if events is None:
                while len(self._events) >= self.max_principals:
                    self._events.popitem(last=False)
                events = deque()
            while events and events[0] <= floor:
                events.popleft()
            self._events[principal] = events
            if len(events) >= self.limit:
                return False
            events.append(now)
            return True
