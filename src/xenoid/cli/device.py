# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import stat
from typing import (
    Any,
    Mapping,
    Optional,
)

from ..archetypes import (
    DEFAULT_ARCHETYPE,
    list_archetypes,
    load_archetype,
    resolve_archetype_path,
)
from ..backend import RuntimeManager
from ..config import InstanceError
from ..convergence import ConvergencePlan
from ..device_identity import (
    DeviceIdentityStore,
    GOOGLE_IDENTITY_MODES,
    GOOGLE_IDENTITY_MODE_OFFLINE,
    GOOGLE_IDENTITY_MODE_ONLINE,
    IdentityError,
    converge_instance_identity,
    generate_boot_id,
    generate_stable_target,
    identity_field_key,
    materialize_profile,
    public_identity_state,
    stable_identity_digest,
    stage_instance_profile_apply,
    validate_identity_value,
    validate_instance_profile,
)
from ..google_services import (
    GoogleServicesError,
    PROVIDER_MICROG,
    PROVIDER_NONE,
)
from ..location import LocationError
from ..storage import StorageError
from ..util import read_json_file, write_json_file
from ._common import _pkg


def cmd_device_archetypes(args: argparse.Namespace) -> int:
    items = [arch.summary() for arch in list_archetypes(args.project_root)]
    _pkg().emit_result(
        {
            "ok": True,
            "default": DEFAULT_ARCHETYPE,
            "archetypes": items,
        },
        args,
        view="archetypes",
    )
    return 0


def cmd_device_collect(args: argparse.Namespace) -> int:
    result = _pkg().transport_client(args).collect_fingerprint()
    if args.out and result.get("ok", True):
        write_json_file(args.out, result)
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def cmd_device_apply(args: argparse.Namespace) -> int:
    profile = read_json_file(args.profile)
    manager = _pkg().runtime(args)
    client = _pkg().daemon(args, manager)
    keep_existing = args.keep_unique and not args.instance_identity
    legacy_keep = keep_existing and _pkg().DeviceIdentityStore(args.context).load() is None
    requested = (
        validate_instance_profile(client, profile) if legacy_keep else stage_instance_profile_apply(
            args.context, manager, client, profile,
            rotate_stable=not args.keep_unique and not args.instance_identity,
        )
    )
    if requested.get("ok") is not True:
        _pkg().print_json(requested)
        return 1
    bootstrap = manager.reconcile_bootstrap()
    if (
        not isinstance(bootstrap, dict)
        or bootstrap.get("transportReady") is not True
        or bootstrap.get("controlReady") is not True
    ):
        code = _pkg()._bootstrap_error(bootstrap)
        result: dict[str, Any] = {
            "ok": False,
            "error": code,
            "bootstrap": bootstrap,
        }
    elif legacy_keep:
        result = client.apply_fingerprint(profile, regenerate_unique=False)
    else:
        result = converge_instance_identity(args.context, manager, client, profile)
        if result.get("ok") is True:
            result["rotated"] = requested["rotated"]
            result["adopted"] = requested["adopted"]
    _pkg().emit_result(result, args)
    return 0 if result.get("ok", False) else 1


def cmd_device_set(args: argparse.Namespace) -> int:
    value: Any = args.value
    key = identity_field_key(args.field)
    if key is not None:
        validate_identity_value(key, value)
    result = _pkg().bootstrap_client(args).set_fingerprint_field(args.field, value)
    if key is not None and result.get("ok") is True:
        state = _pkg().DeviceIdentityStore(args.context).update_field(args.field, value)
        result = {
            "ok": True,
            "daemon": result,
            "identity": public_identity_state(state),
        }
    _pkg().print_json(result)
    return 0 if result.get("ok", False) else 1


def _regeneration_phase_at_least(
    state: Mapping[str, Any],
    phase: str,
) -> bool:
    return _pkg().REGENERATION_PHASES.index(str(state["phase"])) >= _pkg().REGENERATION_PHASES.index(phase)


def _regeneration_result(
    state: Mapping[str, Any],
    *,
    ok: bool,
    error: Optional[str] = None,
    **details: Any,
) -> dict[str, Any]:
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": ok,
        "transactionId": state.get("transactionId"),
        "phase": state.get("phase"),
        **({} if error is None else {"error": error}),
        **details,
    }


def _regeneration_shell_read(manager: RuntimeManager, command: str) -> str:
    result = manager.docker_exec(["sh", "-c", command], timeout=10)
    if result.get("ok") is not True:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "runtime identity surface is unreadable for regeneration verification",
        )
    return str(result.get("stdout", "")).strip()


def _generate_bluetooth_address(before: str, *, oui: str = "F4:F5:E8") -> str:
    prefix = (oui or "F4:F5:E8").strip().upper()
    while True:
        candidate = prefix + ":" + ":".join(f"{octet:02X}" for octet in secrets.token_bytes(3))
        if candidate != before:
            return candidate


def _generate_device_name(before: str, *, model: str = "Pixel 6 Pro") -> str:
    label = (model or "Pixel 6 Pro").strip()
    while True:
        candidate = f"{label} " + secrets.token_hex(3).upper()
        if candidate != before:
            return candidate


def _generate_hostname(before: str) -> str:
    while True:
        candidate = "android-" + secrets.token_hex(6)
        if candidate != before:
            return candidate


def _verify_regeneration_target_state(
    manager: RuntimeManager,
    identity_store: DeviceIdentityStore,
    state: Mapping[str, Any],
) -> dict[str, Any]:
    """Fail-closed live read-back of every regenerated factor."""
    before = state["before"]
    target = state["target"]
    identity = identity_store.load()
    if (
        identity is None
        or stable_identity_digest(identity["stable"]) != target["stableDigest"]
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "stable identity does not match the regeneration target",
        )
    stable = identity["stable"]
    live = {
        "android_id": _pkg()._regeneration_shell_read(manager, "settings get secure android_id"),
        "serial": _pkg()._regeneration_shell_read(manager, "getprop ro.serialno"),
        "boot_serial": _pkg()._regeneration_shell_read(manager, "getprop ro.boot.serialno"),
        "imei": _pkg()._regeneration_shell_read(manager, "getprop persist.xenoid.radio.imei"),
        "imeisv": _pkg()._regeneration_shell_read(manager, "getprop persist.xenoid.radio.imeisv"),
        "boot_id": _pkg()._regeneration_shell_read(
            manager, "cat /proc/sys/kernel/random/boot_id"
        ),
        "device_name": _pkg()._regeneration_shell_read(manager, "settings get global device_name"),
        "bluetooth": _pkg()._regeneration_shell_read(manager, "settings get secure bluetooth_address"),
        "hostname": _pkg()._regeneration_shell_read(manager, "getprop net.hostname"),
        "statfs_fsid": _pkg()._regeneration_shell_read(
            manager, "cat /data/local/tmp/xenoid-profile/statfs_fsid 2>/dev/null || true"
        ),
        "drm_device_unique_id": _pkg()._regeneration_shell_read(
            manager, "cat /data/local/tmp/xenoid-profile/drm_device_unique_id 2>/dev/null || true"
        ),
        "ssaid_present": _pkg()._regeneration_shell_read(
            manager, "test -f /data/system/users/0/settings_ssaid.xml && echo 1 || echo 0"
        ),
    }
    statfs_status = manager.shared_protection_status().get("statfsFsid")
    if (
        not isinstance(statfs_status, Mapping)
        or statfs_status.get("ok") is not True
        or statfs_status.get("running") is not True
        or statfs_status.get("published") is not True
        or statfs_status.get("staged") != target["statfsFsid"]
        or statfs_status.get("kernel") != target["statfsFsid"]
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "kernel statfs FSID diverges from the regeneration target",
        )
    expected = {
        "android_id": stable["androidId"],
        "serial": stable["serial"],
        "boot_serial": stable["serial"],
        "imei": stable["imei"],
        "imeisv": stable["imeisv"],
        "boot_id": target["bootId"],
        "device_name": target["deviceName"],
        "bluetooth": target["bluetoothAddress"],
        "hostname": target["hostname"],
        "statfs_fsid": target["statfsFsid"],
        "drm_device_unique_id": target["drmDeviceUniqueId"],
    }
    diverged = [key for key, value in expected.items() if live[key] != value]
    if diverged:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "regenerated identity diverges from its fixed target: " + ", ".join(sorted(diverged)),
        )
    if live["ssaid_present"] not in {"0", "1"}:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "per-app SSAID state is unreadable after regeneration",
        )
    snapshot = manager.regeneration_snapshot()
    if (
        snapshot.get("containerId") != state["before"]["containerId"]
        or snapshot.get("containerEpoch") != state["before"]["containerEpoch"]
        or snapshot.get("imageId") != state["before"]["imageId"]
        or snapshot.get("imageInputSha256")
        != state["before"]["imageInputSha256"]
        or snapshot.get("imageBootInputSha256")
        != state["before"]["imageBootInputSha256"]
    ):
        raise IdentityError(
            "device_regeneration_container_changed",
            "regeneration runtime no longer matches its journal",
        )
    if snapshot["runtimeEpoch"] == before["runtimeEpoch"]:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "runtime epoch did not change across the soft reboot",
        )
    if (
        snapshot["simEpoch"] != target["simEpoch"]
        or snapshot["locationDigest"] != target["locationProfileDigest"]
        or snapshot["googleBindingDigest"] != target["googleBindingDigest"]
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "SIM, location, or Google binding state diverges from the fixed target",
        )
    google_identity = _pkg()._regeneration_google_identity(
        manager,
        state,
        activate=False,
    )
    if google_identity.get("ok") is not True:
        raise IdentityError(
            "device_regeneration_state_invalid",
            "app-visible Google identity diverges from the regenerated target",
        )
    return {"snapshot": snapshot, "googleIdentity": google_identity}


def _regeneration_base_profile(
    manager: RuntimeManager,
    client: Any,
) -> dict[str, Any]:
    """Load the instance's fingerprint profile exactly as identity convergence does."""
    dumped = client.profile_helper_dump()
    raw = dumped.get("stdout") if isinstance(dumped, dict) else None
    profile: Any = None
    if isinstance(raw, str) and 0 < len(raw.encode("utf-8")) <= 256 * 1024:
        try:
            profile = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError):
            profile = None
    if not isinstance(profile, dict) or profile.get("schema") != "dev.xenoid.fingerprint/v1":
        canonical = resolve_archetype_path(
            getattr(manager.config, "device_archetype", DEFAULT_ARCHETYPE),
            manager.context.project_root,
        )
        try:
            info = canonical.lstat()
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 256 * 1024:
                raise OSError("canonical device profile is unsafe")
            profile = json.loads(canonical.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise IdentityError(
                "device_profile_required",
                "identity regeneration requires the canonical Raven profile",
            ) from exc
    if not isinstance(profile, dict) or profile.get("schema") != "dev.xenoid.fingerprint/v1":
        raise IdentityError(
            "device_profile_required",
            "identity regeneration requires the canonical Raven profile",
        )
    return profile


def _stage_regeneration_drm(
    manager: RuntimeManager,
    device_unique_id: str,
) -> dict[str, Any]:
    return manager.stage_drm_identity(device_unique_id)


def _rehydrate_regeneration_target(
    manager: RuntimeManager,
    client: Any,
    identity_store: DeviceIdentityStore,
    state: Mapping[str, Any],
) -> dict[str, Any]:
    target = state["target"]
    if _pkg()._regeneration_phase_at_least(state, "props_committed"):
        identity = identity_store.load()
        if not isinstance(identity, Mapping):
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        boot = identity.get("pending") or identity.get("active")
        if not isinstance(boot, Mapping):
            return {"ok": False, "error": "device_regeneration_state_invalid"}
        profile = _pkg()._regeneration_base_profile(manager, client)
        effective = materialize_profile(profile, identity, boot)
        applied = client.apply_fingerprint(effective, regenerate_unique=False)
        if not isinstance(applied, Mapping) or applied.get("ok") is not True:
            return {"ok": False, "error": "device_identity_apply_failed"}
        drm = _pkg()._stage_regeneration_drm(manager, str(target["drmDeviceUniqueId"]))
        if drm.get("ok") is not True:
            return {"ok": False, "error": "drm_identity_stage_failed"}
        hostname = client.set_fingerprint_field("net.hostname", target["hostname"])
        if not isinstance(hostname, Mapping) or hostname.get("ok") is not True:
            return {"ok": False, "error": "profile_field_apply_failed", "field": "net.hostname"}
        hidden = client.hide_apply()
        if not isinstance(hidden, Mapping) or hidden.get("ok") is not True:
            return {"ok": False, "error": "hide_apply_failed"}
    if _pkg()._regeneration_phase_at_least(state, "settings_committed"):
        for field, value in (
            ("device_name", target["deviceName"]),
            ("bluetooth_address", target["bluetoothAddress"]),
        ):
            applied = client.set_fingerprint_field(field, value)
            if not isinstance(applied, Mapping) or applied.get("ok") is not True:
                return {"ok": False, "error": "profile_field_apply_failed", "field": field}
    if _pkg()._regeneration_phase_at_least(state, "storage_identity_committed"):
        fsid = manager.shared_protection_manager().set_statfs_fsid(
            str(target["statfsFsid"])
        )
        if fsid.get("ok") is not True:
            return {
                "ok": False,
                "error": str(fsid.get("error") or "statfs_fsid_param_failed"),
            }
    return {"ok": True}


def _regeneration_google_preflight(
    manager: RuntimeManager,
    transaction_id: str,
    google_identity_mode: str = GOOGLE_IDENTITY_MODE_OFFLINE,
) -> dict[str, Any]:
    """Deterministic host-only Google gate, safe to run before journaling.

    Only local state is consulted: the configured provider, the committed
    runtime binding's compatibility with the current spec, and the derived
    GSF target. Runtime health is proven separately by the verified no-op
    convergence plan and by the post-journal ``reconcile_google`` pass, so
    this preflight never calls a runtime status path that could repair or
    rekey Google identity before the journal owns the fixed targets.
    """
    provider = manager.cfg.google_services_provider
    if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE and provider != PROVIDER_MICROG:
        return {"ok": False, "error": "google_identity_rotation_unsupported"}
    if provider == PROVIDER_NONE:
        return {"ok": True, "skipped": True}
    if provider != PROVIDER_MICROG:
        return {"ok": False, "error": "google_identity_rotation_unsupported"}
    binding_store = _pkg().GoogleBindingStore(manager.context, manager.lease)
    try:
        binding = binding_store.load()
        if binding is None or binding.get("state") != "committed":
            raise GoogleServicesError(
                "google_services_runtime_not_ready",
                "Google runtime binding is not committed",
            )
        project_root = getattr(manager.context, "project_root", None)
        runtime_api = (
            load_archetype(
                getattr(manager.cfg, "device_archetype", DEFAULT_ARCHETYPE),
                project_root,
            ).api_level
            if project_root is not None
            else 33
        )
        spec = _pkg().resolve_google_runtime_spec(
            manager.context,
            manager.cfg,
            "device-regeneration-preflight",
            require_assets=False,
            runtime_api=runtime_api,
        )
        if not _pkg().binding_matches(binding, spec):
            raise GoogleServicesError(
                "google_services_new_instance_required",
                "Google runtime binding does not match the configured spec",
            )
        binding_store.regeneration_gsf_android_id(transaction_id)
    except GoogleServicesError as exc:
        return {"ok": False, "error": exc.code}
    return {"ok": True}


def _regeneration_google_identity(
    manager: RuntimeManager,
    state: Mapping[str, Any],
    *,
    activate: bool,
) -> dict[str, Any]:
    if state.get("googleIdentityMode") == GOOGLE_IDENTITY_MODE_ONLINE:
        return _pkg()._regeneration_online_google_identity(manager, state, activate=activate)
    provider = manager.cfg.google_services_provider
    if provider == PROVIDER_NONE:
        return {
            "ok": True,
            "skipped": True,
            "reason": "google_services_disabled",
        }
    if provider != PROVIDER_MICROG:
        return {
            "ok": False,
            "error": "google_identity_rotation_unsupported",
        }
    try:
        gsf_android_id = _pkg().GoogleBindingStore(
            manager.context,
            manager.lease,
        ).regeneration_gsf_android_id(str(state["transactionId"]))
    except GoogleServicesError as exc:
        return {"ok": False, "error": exc.code}
    expected_gsf_digest = hashlib.sha256(
        gsf_android_id.encode("ascii")
    ).hexdigest()
    empty_advertising_digest = hashlib.sha256(
        b"00000000-0000-0000-0000-000000000000"
    ).hexdigest()
    client = manager.daemon_client(timeout=30.0)
    before = state["before"]

    def verified(value: Any) -> Optional[dict[str, Any]]:
        if not isinstance(value, dict) or value.get("ok") is not True:
            return None
        advertising_digest = value.get("advertisingIdSha256")
        gsf_digest = value.get("gsfAndroidIdSha256")
        if (
            not isinstance(advertising_digest, str)
            or not isinstance(gsf_digest, str)
            or gsf_digest != expected_gsf_digest
            or advertising_digest == empty_advertising_digest
            or advertising_digest == before["advertisingIdDigest"]
            or gsf_digest == before["gsfAndroidIdDigest"]
        ):
            return None
        return {
            "ok": True,
            "provider": PROVIDER_MICROG,
            "rotated": True,
            "advertisingIdSha256": advertising_digest,
            "gsfAndroidIdSha256": gsf_digest,
        }

    def accepted(value: Any) -> Optional[dict[str, Any]]:
        candidate = verified(value)
        if candidate is None:
            return None
        # Digests alone do not prove durability: a seed that crashed between
        # the provider write and the marker publication reads back matching
        # but is one GMS restart away from reverting, and a stale nonempty
        # marker passes a bare existence check. Accept only on the daemon's
        # strict offlineSeeded proof (marker file hygiene plus marker GSF ==
        # provider GSF); otherwise the caller runs the idempotent activate,
        # which always republishes the marker.
        if value.get("offlineSeeded") is not True:
            return None
        return candidate

    if activate:
        current = client.google_identity_inspect(timeout=60.0)
        current_accepted = accepted(current)
        if current_accepted is not None:
            result = client.google_identity_status(timeout=60.0)
        else:
            result = client.google_identity_activate(gsf_android_id, timeout=60.0)
    else:
        result = client.google_identity_inspect(timeout=60.0)
    final = accepted(result)
    if final is not None:
        return final
    if not isinstance(result, dict) or result.get("ok") is not True:
        return {
            "ok": False,
            "error": str(
                result.get("error") if isinstance(result, dict) else None
                or "google_identity_rotation_failed"
            ),
        }
    return {
        "ok": False,
        "error": "google_identity_rotation_unverified",
    }


def _regeneration_online_google_identity(
    manager: RuntimeManager,
    state: Mapping[str, Any],
    *,
    activate: bool,
) -> dict[str, Any]:
    if manager.cfg.google_services_provider != PROVIDER_MICROG:
        return {"ok": False, "error": "google_identity_rotation_unsupported"}
    before = state["before"]
    expected = state.get("observedOnlineGsfDigest", "")
    empty_ad = hashlib.sha256(b"00000000-0000-0000-0000-000000000000").hexdigest()
    client = manager.daemon_client(timeout=30.0)

    def accepted(value: Any) -> Optional[dict[str, Any]]:
        if not isinstance(value, Mapping) or value.get("ok") is not True:
            return None
        gsf = value.get("gsfAndroidIdSha256")
        advertising = value.get("advertisingIdSha256")
        if (
            value.get("offlineSeeded") is not False
            or value.get("gsfAndroidIdPresent") is not True
            or not isinstance(gsf, str)
            or re.fullmatch(r"[0-9a-f]{64}", gsf) is None
            or gsf == before["gsfAndroidIdDigest"]
            or expected and gsf != expected
            or not isinstance(advertising, str)
            or re.fullmatch(r"[0-9a-f]{64}", advertising) is None
            or advertising in {empty_ad, before["advertisingIdDigest"]}
        ):
            return None
        return {
            "ok": True,
            "provider": PROVIDER_MICROG,
            "rotated": True,
            "googleIdentityMode": "provider-managed",
            "advertisingIdSha256": advertising,
            "gsfAndroidIdSha256": gsf,
        }

    # A lost reply is adopted only after a journal-owned request. Rebinding may
    # heal the opaque GAID, but must never reset a committed server GSF identity.
    if expected and state.get("onlineCheckinRequested") is True:
        current = client.google_identity_status(timeout=30.0) if activate else client.google_identity_inspect(timeout=30.0)
        result = accepted(current)
        if result is not None:
            return result
    if not activate or expected:
        return {"ok": False, "error": "google_online_checkin_failed"}
    result = manager.activate_google_online_checkin(
        previous_gsf_sha256=str(before["gsfAndroidIdDigest"]),
        previous_advertising_sha256=str(before["advertisingIdDigest"]),
        timeout_sec=60.0,
    )
    verified = accepted(result)
    return verified or {"ok": False, "error": "google_online_checkin_failed"}


def _regeneration_plan_is_runtime_only(plan: ConvergencePlan) -> bool:
    """A fresh regeneration may inspect/accept, but must not converge state."""
    return (
        plan.resolution == "complete"
        and plan.image_action == "reuse-selected"
        and plan.runtime_action == "reuse"
        and plan.boot_seed_action == "none"
        and plan.daemon_action == "reuse"
        and not plan.deploy_components
        and plan.identity_action == "reuse"
        and plan.location_action == "reuse"
        and plan.proxy_action == "reuse"
        and plan.keybox_action == "reuse"
        and plan.camera_action == "reuse"
        and plan.google_action == "reuse"
        and plan.protection_action == "reuse"
    )


def _regeneration_runtime_preflight(manager: RuntimeManager) -> dict[str, Any]:
    """Prove the checkout and live runtime are converged before journaling.

    Strictly observational: the only executor call is a dry-run inspection,
    and acceptance is the verified runtime-only no-op plan itself. The plan
    is never executed — there is no accept run and no auto follow-up, so a
    fresh regeneration cannot mutate runtime, journal, or identity state
    before ``RegenerationJournal.prepare`` owns the fixed targets.
    """
    executor = _pkg().ConvergenceExecutor(manager)
    inspected = executor.run(skip_build=True, dry_run=True)
    raw_plan = inspected.get("plan") if isinstance(inspected, Mapping) else None
    try:
        plan = (
            ConvergencePlan.from_dict(raw_plan)
            if isinstance(raw_plan, Mapping)
            else None
        )
    except Exception:
        plan = None
    if (
        not isinstance(inspected, dict)
        or inspected.get("ok") is not True
        or inspected.get("dryRun") is not True
        or plan is None
        or inspected.get("initialPlanDigest") != plan.plan_digest
        or not _pkg()._regeneration_plan_is_runtime_only(plan)
    ):
        return {
            "ok": False,
            "error": "device_regeneration_runtime_not_converged",
            "convergence": inspected,
        }
    return {"ok": True, "convergence": inspected}


def _regeneration_preflight_failure(
    error: str,
    **details: Any,
) -> dict[str, Any]:
    """Canonical v3 failure before any journal exists.

    ``phase`` is the external ``preflight`` marker, never a journal phase:
    no transaction was prepared, so nothing can be resumed.
    """
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": False,
        "resumed": False,
        "phase": "preflight",
        "runtimeOnly": True,
        "containerRecreated": False,
        "error": error,
        **details,
    }


def _regeneration_exception_result(context: Any, exc: Exception) -> dict[str, Any]:
    """Canonical v3 failure envelope for an interrupted execution.

    When a journal exists its transaction and live phase identify the
    resumable attempt; before journaling the failure is a preflight-class
    result with ``resumed`` false. Raw target values stay journal-private
    either way.
    """
    result: dict[str, Any] = {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": False,
        "runtimeOnly": True,
        "containerRecreated": False,
        "error": getattr(exc, "code", "device_regeneration_state_invalid"),
    }
    try:
        state = _pkg().RegenerationJournal(context).load()
    except IdentityError:
        state = None
    if state is None:
        result["resumed"] = False
        result["phase"] = "preflight"
    else:
        result["resumed"] = True
        result["transactionId"] = state["transactionId"]
        result["phase"] = state["phase"]
    return result


def _regeneration_google_runtime_postcondition(
    manager: RuntimeManager,
    google_identity_mode: str = GOOGLE_IDENTITY_MODE_OFFLINE,
) -> dict[str, Any]:
    """Require a ready runtime in the journal-selected Google identity mode."""
    google_runtime = manager.reconcile_google("reuse")
    if not isinstance(google_runtime, dict) or google_runtime.get("ok") is not True:
        return {
            "ok": False,
            "error": str(
                google_runtime.get("error")
                if isinstance(google_runtime, Mapping)
                else None
            )
            or "google_services_runtime_not_ready",
            "googleRuntime": google_runtime,
        }
    expected_mode = (
        "provider-managed"
        if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE
        else "offline-seeded"
    )
    if (
        manager.cfg.google_services_provider == PROVIDER_MICROG
        and google_runtime.get("googleIdentityMode") != expected_mode
    ):
        return {
            "ok": False,
            "error": "google_online_checkin_failed" if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE else "google_identity_not_offline_seeded",
            "googleRuntime": google_runtime,
        }
    return {"ok": True, "googleRuntime": google_runtime}


def _regeneration_dry_run_result(
    state: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    phase = str(state["phase"]) if state is not None else None
    completed = _pkg().REGENERATION_PHASES.index(phase) if phase is not None else -1
    return {
        "schema": "dev.xenoid.device-regenerate/v3",
        "ok": True,
        "dryRun": True,
        "resumed": state is not None,
        "phase": phase,
        "runtimeOnly": True,
        "containerRecreated": False,
        "actions": list(_pkg().REGENERATION_PHASES[completed + 1 :]),
    }


def _regeneration_success_result(
    state: Mapping[str, Any],
    *,
    resumed: bool,
    cleaned: bool = False,
    google_identity: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    regeneration = {
        "schema": "dev.xenoid.device-regenerate/v3",
        "transactionId": state["transactionId"],
        "resumed": resumed,
        "phase": "committed",
        "runtimeOnly": True,
        "containerRecreated": False,
        **({"cleaned": True} if cleaned else {}),
        **(
            {"googleIdentity": dict(google_identity)}
            if isinstance(google_identity, Mapping)
            else {}
        ),
    }
    return {**regeneration, "ok": True, "regeneration": regeneration}


def _execute_device_regeneration(args: argparse.Namespace) -> dict[str, Any]:
    try:
        return _pkg()._execute_device_regeneration_locked(args)
    finally:
        # Even interruption after GmsCore's mutation preserves the journal and
        # quarantines egress until this transaction re-establishes its network.
        state = _pkg().RegenerationJournal(args.context).load()
        if state is not None and state.get("googleIdentityMode") == GOOGLE_IDENTITY_MODE_ONLINE:
            quarantined = _pkg().runtime(args).quarantine_proxy_for_lifecycle()
            if quarantined.get("ok") is not True:
                raise IdentityError("proxy_quarantine_failed", "online regeneration egress could not be quarantined")


def _execute_device_regeneration_locked(args: argparse.Namespace) -> dict[str, Any]:
    context = args.context
    identity_store = _pkg().DeviceIdentityStore(context)
    journal = _pkg().RegenerationJournal(context)
    manager = _pkg().runtime(args)
    state = journal.load()
    resumed = state is not None
    operation_id = getattr(args, "operation_id", None)
    if operation_id is not None and (
        not isinstance(operation_id, str)
        or re.fullmatch(r"[0-9a-f]{32}", operation_id) is None
        or (state is not None and state["transactionId"] != operation_id)
    ):
        raise IdentityError("device_regeneration_state_invalid", "invalid pinned regeneration transaction")
    requested_mode = getattr(args, "google_identity_mode", None)
    google_identity_mode = (
        state.get("googleIdentityMode", GOOGLE_IDENTITY_MODE_OFFLINE)
        if state is not None
        else requested_mode or GOOGLE_IDENTITY_MODE_OFFLINE
    )
    if google_identity_mode not in GOOGLE_IDENTITY_MODES or (
        state is not None and requested_mode is not None and requested_mode != google_identity_mode
    ):
        raise IdentityError("device_regeneration_mode_mismatch", "Google identity mode differs from the pending regeneration")
    if state is not None:
        engine = manager.ensure_engine_started()
        if engine.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(engine.get("error") or "engine_unavailable"),
                engine=engine,
            )
        pinned = state["before"]
        # An engine/VM reboot unloads the kmod and eBPF; restore the exact
        # journal-pinned protection deployment while no runtime is active,
        # before starting the pinned container. A checkout change during the
        # pending transaction fails closed as inputs-changed.
        protection = manager.maintain_shared_protection(
            expected_digest=str(pinned["protectionExpectedDigest"])
        )
        if protection.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    protection.get("error") or "shared_protection_not_ready"
                ),
                protection=protection,
            )
        resumed_runtime = manager.ensure_regeneration_runtime(
            str(pinned["containerId"]),
            str(pinned["containerEpoch"]),
            str(pinned["imageId"]),
            str(pinned["imageInputSha256"]),
            str(pinned["imageBootInputSha256"]),
        )
        if resumed_runtime.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    resumed_runtime.get("error")
                    or "device_regeneration_runtime_unavailable"
                ),
                runtime=resumed_runtime,
            )
        # A stopped container restarts without rootd or any reconciled
        # control-plane component; re-provision before rehydration calls
        # reach them, then re-run the single-user guard before mutating.
        bootstrap = manager.reconcile_bootstrap()
        if bootstrap.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    bootstrap.get("error") or "bootstrap_reconcile_failed"
                ),
                bootstrap=bootstrap,
            )
        manager.assert_regeneration_single_user()
    if state is None:
        identity = identity_store.load()
        transaction_id = operation_id or secrets.token_hex(16)
        # Deterministic host-only gates run before anything can mutate: the
        # Google provider/binding preflight reads only local state, and the
        # runtime preflight accepts only a verified no-op dry-run plan.
        google_preflight = _pkg()._regeneration_google_preflight(manager, transaction_id, google_identity_mode)
        if google_preflight.get("ok") is not True:
            return _pkg()._regeneration_preflight_failure(
                str(
                    google_preflight.get("error")
                    or "google_identity_rotation_unsupported"
                ),
            )
        runtime_preflight = _pkg()._regeneration_runtime_preflight(manager)
        if runtime_preflight.get("ok") is not True:
            return _pkg()._regeneration_preflight_failure(
                str(
                    runtime_preflight.get("error")
                    or "device_regeneration_runtime_not_converged"
                ),
                convergence=runtime_preflight.get("convergence"),
            )
        if identity is None:
            # Structural invariant: a verified no-op preflight means the
            # identity component is converged, hence initialized. Never
            # create identity state outside the journal transaction.
            raise IdentityError(
                "device_regeneration_state_invalid",
                "device identity must be initialized before regeneration",
            )
        before = manager.regeneration_snapshot()
        sim_epoch = secrets.token_hex(16)
        while sim_epoch == before["simEpoch"]:
            sim_epoch = secrets.token_hex(16)
        statfs_fsid = secrets.token_hex(8)
        while statfs_fsid == before["statfsFsid"] or int(statfs_fsid, 16) == 0:
            statfs_fsid = secrets.token_hex(8)
        drm_id = secrets.token_hex(16)
        while drm_id == before["drmDeviceUniqueId"]:
            drm_id = secrets.token_hex(16)
        location_target = _pkg().LocationStateStore(
            context.state_root, manager.cfg.network_dns_servers
        ).regeneration_target(sim_epoch)
        arch = load_archetype(
            getattr(manager.cfg, "device_archetype", DEFAULT_ARCHETYPE),
            context.project_root,
        )
        stable_target = generate_stable_target(identity["stable"], imei_tac=arch.imei_tac)
        target = {
            "stableDigest": stable_identity_digest(stable_target),
            "stable": stable_target,
            "simEpoch": sim_epoch,
            "locationProfileDigest": location_target["profileDigest"],
            "bootId": generate_boot_id(),
            "statfsFsid": statfs_fsid,
            "bluetoothAddress": _pkg()._generate_bluetooth_address(before["bluetoothAddress"], oui=arch.bluetooth_oui),
            "deviceName": _pkg()._generate_device_name(before["deviceName"], model=arch.model),
            "hostname": _pkg()._generate_hostname(before["hostname"]),
            "googleBindingDigest": before["googleBindingDigest"],
            "drmDeviceUniqueId": drm_id,
        }
        # The journal owns every fixed target before any identity store
        state = journal.prepare(transaction_id, before, target, google_identity_mode=google_identity_mode)
    else:
        pending = identity_store.load()
        pending_stable = (
            pending.get("pendingStable") if isinstance(pending, Mapping) else None
        )
        mismatch = (
            isinstance(pending_stable, Mapping)
            and (
                pending_stable.get("transactionId") != state["transactionId"]
                or pending_stable.get("digest") != state["target"]["stableDigest"]
            )
        )
        if (
            mismatch and state["phase"] != "prepared"
            or not isinstance(pending_stable, Mapping)
            and state["phase"] not in {"prepared", "committed"}
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "regeneration journal and stable target disagree",
            )
    client = manager.daemon_client(timeout=30.0)
    if resumed:
        rehydrated = _pkg()._rehydrate_regeneration_target(
            manager,
            client,
            identity_store,
            state,
        )
        if rehydrated.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    rehydrated.get("error")
                    or "device_regeneration_rehydrate_failed"
                ),
                rehydrate=rehydrated,
            )

    if state["phase"] == "committed":
        current_identity = identity_store.load()
        if (
            current_identity is None
            or stable_identity_digest(current_identity["stable"])
            != state["target"]["stableDigest"]
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "committed regeneration stable identity does not match target",
            )
        # The committed marker is only a crash-resume hint: re-prove the live
        # surfaces and the Google postconditions before clearing anything.
        google_identity = _pkg()._regeneration_google_identity(
            manager,
            state,
            activate=False,
        )
        if google_identity.get("ok") is not True:
            # A seed that crashed before marker publication reads back
            # matching but unseeded; one idempotent activate completes it.
            google_identity = _pkg()._regeneration_google_identity(
                manager,
                state,
                activate=True,
            )
        if google_identity.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    google_identity.get("error")
                    or "google_identity_rotation_unverified"
                ),
                googleIdentity=google_identity,
            )
        verified_committed = _pkg()._verify_regeneration_target_state(
            manager,
            identity_store,
            state,
        )
        google_identity = verified_committed["googleIdentity"]
        google_runtime = _pkg()._regeneration_google_runtime_postcondition(manager, google_identity_mode)
        if google_runtime.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    google_runtime.get("error")
                    or "google_services_runtime_not_ready"
                ),
                googleIdentity=google_identity,
                googleRuntime=google_runtime.get("googleRuntime"),
            )
        _pkg().SnapshotStore.record_clone_identity_commit(manager, state["transactionId"])
        if isinstance(pending_stable, Mapping):
            identity_store.clear_regeneration_stable(state["transactionId"])
        manager.clear_regeneration_restart_receipt(str(state["transactionId"]))
        journal.clear()
        return _pkg()._regeneration_success_result(
            state,
            resumed=True,
            cleaned=True,
            google_identity=google_identity,
        )
    if not _pkg()._regeneration_phase_at_least(state, "staged"):
        staged_identity = identity_store.load()
        if not isinstance(staged_identity, Mapping):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "device identity disappeared during regeneration",
            )
        staged_pending = staged_identity.get("pendingStable")
        if (
            isinstance(staged_pending, Mapping)
            and staged_pending.get("transactionId") != state["transactionId"]
        ):
            # Legacy v1/v2 delete-and-rerun recovery is now journal-owned:
            # the new transaction's fixed targets exist before the orphan
            # marker is cleared. The live stable must still equal the
            # journal's observed before digest, binding cleanup to this attempt.
            if (
                stable_identity_digest(staged_identity["stable"])
                != state["before"]["stableDigest"]
            ):
                raise IdentityError(
                    "device_regeneration_state_invalid",
                    "orphaned stable target does not match regeneration before-state",
                )
            identity_store.recover_orphaned_regeneration_stable()
            staged_identity = identity_store.load()
            staged_pending = (
                staged_identity.get("pendingStable")
                if isinstance(staged_identity, Mapping)
                else None
            )
        if not isinstance(staged_pending, Mapping):
            # Crash between journal prepare and store staging: re-stage the
            # exact journal-fixed target; the call is idempotent.
            staged_identity = identity_store.prepare_regeneration_stable(
                str(state["transactionId"]),
                state["target"]["stable"],
            )
            staged_pending = staged_identity.get("pendingStable")
        if (
            not isinstance(staged_pending, Mapping)
            or staged_pending.get("transactionId") != state["transactionId"]
            or staged_pending.get("digest") != state["target"]["stableDigest"]
        ):
            raise IdentityError(
                "device_regeneration_state_invalid",
                "stable regeneration target was not persisted",
            )
        identity_store.stage_regeneration_boot(str(state["target"]["bootId"]))
        committed_identity = identity_store.commit_regeneration_stable(
            str(state["transactionId"])
        )
        if stable_identity_digest(committed_identity["stable"]) != state["target"]["stableDigest"]:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "stable identity did not reach its fixed target",
            )
        state = journal.advance("staged")
    identity = identity_store.load()
    stable = identity.get("stable") if isinstance(identity, Mapping) else None
    pending_boot = identity.get("pending") if isinstance(identity, Mapping) else None
    active_boot = identity.get("active") if isinstance(identity, Mapping) else None
    active_boot_matches = (
        isinstance(active_boot, Mapping)
        and active_boot.get("bootId") == state["target"]["bootId"]
    )
    pending_boot_matches = (
        isinstance(pending_boot, Mapping)
        and pending_boot.get("bootId") == state["target"]["bootId"]
    )
    boot_matches = (
        active_boot_matches
        if _pkg()._regeneration_phase_at_least(state, "soft_rebooted")
        else pending_boot_matches or active_boot_matches
    )
    if (
        not isinstance(stable, Mapping)
        or stable_identity_digest(stable) != state["target"]["stableDigest"]
        or not boot_matches
    ):
        raise IdentityError(
            "device_regeneration_state_invalid",
            "staged identity does not match the fixed target",
        )
    if not _pkg()._regeneration_phase_at_least(state, "props_committed"):
        profile = _pkg()._regeneration_base_profile(manager, client)
        effective = materialize_profile(profile, identity, pending_boot)
        applied = client.apply_fingerprint(effective, regenerate_unique=False)
        if not isinstance(applied, dict) or applied.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    applied.get("error") if isinstance(applied, dict) else None
                    or "device_identity_apply_failed"
                ),
            )
        staged_drm = _pkg()._stage_regeneration_drm(
            manager,
            str(state["target"]["drmDeviceUniqueId"]),
        )
        if staged_drm.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error="drm_identity_stage_failed",
            )
        hostname = client.set_fingerprint_field(
            "net.hostname", state["target"]["hostname"]
        )
        if not isinstance(hostname, dict) or hostname.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error="profile_field_apply_failed",
                field="net.hostname",
            )
        hidden = client.hide_apply()
        if not isinstance(hidden, dict) or hidden.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(hidden.get("error") if isinstance(hidden, dict) else None
                          or "hide_apply_failed"),
            )
        state = journal.advance("props_committed")
    if not _pkg()._regeneration_phase_at_least(state, "settings_committed"):
        for field, value in (
            ("device_name", state["target"]["deviceName"]),
            ("bluetooth_address", state["target"]["bluetoothAddress"]),
        ):
            applied = client.set_fingerprint_field(field, value)
            if not isinstance(applied, dict) or applied.get("ok") is not True:
                return _pkg()._regeneration_result(
                    state,
                    ok=False,
                    error="profile_field_apply_failed",
                    field=field,
                )
        state = journal.advance("settings_committed")
    if not _pkg()._regeneration_phase_at_least(state, "radio_committed"):
        location_store = _pkg().LocationStateStore(context.state_root, manager.cfg.network_dns_servers)
        location_state = location_store.rotate_sim_identity(
            sim_epoch=str(state["target"]["simEpoch"]),
            expected_epoch=str(state["before"]["simEpoch"]),
            expected_profile_digest=str(
                state["target"]["locationProfileDigest"]
            ),
        )
        epoch = manager._daemon_runtime_epoch()
        if epoch is None:
            return _pkg()._regeneration_result(state, ok=False, error="device_runtime_not_running")
        pending_location = location_state.get("pending")
        if (
            isinstance(pending_location, Mapping)
            and pending_location.get("phase") == "armed"
            and pending_location.get("stagedRuntimeEpoch") != epoch
        ):
            # Retry after a crash between arm_restart and the journal advance
            # where the daemon also restarted (START_STICKY): the arm proof is
            # stale, so rewind and re-stage against the live daemon.
            location_state = location_store.restage(epoch)
        _pkg()._location_stage(location_store, client, location_state, epoch, mark=True)
        location_store.arm_restart()
        state = journal.advance("radio_committed")
    if not _pkg()._regeneration_phase_at_least(state, "storage_identity_committed"):
        fsid = manager.shared_protection_manager().set_statfs_fsid(
            str(state["target"]["statfsFsid"])
        )
        if fsid.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(fsid.get("error") or "statfs_fsid_param_failed"),
            )
        state = journal.advance("storage_identity_committed")
    if not _pkg()._regeneration_phase_at_least(state, "soft_rebooted"):
        location_store = _pkg().LocationStateStore(context.state_root)
        location_state = location_store.load()
        if not isinstance(location_state, Mapping):
            raise LocationError("location_state_missing")
        active = location_state.get("active")
        pending_location = location_state.get("pending")
        already_promoted = (
            isinstance(active, Mapping)
            and str(active.get("profileDigest"))
            == str(state["target"]["locationProfileDigest"])
            and str(active.get("simEpoch")) == str(state["target"]["simEpoch"])
        )
        restart_observed = already_promoted
        if not already_promoted:
            if not isinstance(pending_location, Mapping):
                raise LocationError("location_pending_missing")
            location_phase = pending_location.get("phase")
            if location_phase not in {"armed", "restarted"}:
                raise LocationError("location_phase_invalid")
            completed_userspace = state["restartCompletedUserspaceEpoch"]
            requested_userspace = state["restartRequestedUserspaceEpoch"]
            if completed_userspace:
                # The journal already records a completed restart. That is the
                # single authoritative fact for exactly-once: a momentarily
                # unreadable rootd receipt (for example a transient docker exec
                # failure) must never downgrade this to "not restarted" and
                # trigger a second destructive reboot that re-wipes SSAIDs.
                restart_observed = True
            elif requested_userspace:
                current_userspace_epoch = manager._userspace_runtime_epoch()
                if current_userspace_epoch is None:
                    return _pkg()._regeneration_result(
                        state, ok=False, error="device_runtime_not_running"
                    )
                receipt = manager.regeneration_restart_receipt(
                    str(state["transactionId"])
                )
                if (
                    receipt.get("ok") is True
                    and requested_userspace != current_userspace_epoch
                ):
                    # The rootd receipt proves the delete+RIL+zygote command
                    # reached its final instruction; the changed epoch proves
                    # the requested restart took effect.
                    state = journal.advance(
                        "storage_identity_committed",
                        restartCompletedUserspaceEpoch=current_userspace_epoch,
                    )
                    restart_observed = True
        if not restart_observed and not state["restartRequestedUserspaceEpoch"]:
            # Persist the pre-restart userspace epoch before the reboot so a
            # crash between the reboot and the completion record stays
            # provable and never triggers a second restart.
            requested_userspace_epoch = manager._userspace_runtime_epoch()
            if requested_userspace_epoch is None:
                return _pkg()._regeneration_result(
                    state, ok=False, error="device_runtime_not_running"
                )
            state = journal.advance(
                "storage_identity_committed",
                restartRequestedUserspaceEpoch=requested_userspace_epoch,
            )

        rebooted = manager.soft_reboot(
            require_health=False,
            reset_ssaid=not restart_observed,
            userspace_restart_observed=restart_observed,
            restart_receipt=str(state["transactionId"]),
        )
        if rebooted.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(rebooted.get("error") or "soft_reboot_timeout"),
                softReboot=rebooted,
            )
        new_epoch = manager._daemon_runtime_epoch()
        if new_epoch is None:
            return _pkg()._regeneration_result(
                state, ok=False, error="device_runtime_not_running"
            )
        new_userspace_epoch = manager._userspace_runtime_epoch()
        if new_userspace_epoch is None:
            return _pkg()._regeneration_result(
                state, ok=False, error="device_runtime_not_running"
            )
        if manager.regeneration_restart_receipt(
            str(state["transactionId"])
        ).get("ok") is not True:
            return _pkg()._regeneration_result(
                state, ok=False, error="soft_reboot_receipt_missing"
            )
        state = journal.advance(
            "storage_identity_committed",
            restartCompletedUserspaceEpoch=new_userspace_epoch,
        )
        if not already_promoted:
            if location_phase == "armed":
                location_store.mark_restarted(new_epoch)
            location_state = location_store.load()
            if not isinstance(location_state, Mapping):
                raise LocationError("location_state_missing")
            digest = location_store.target_profile(location_state)["identityDigest"]
            verified = client.location_verify(digest, new_epoch)
            if (
                not isinstance(verified, dict)
                or verified.get("ok") is not True
                or verified.get("verified") is not True
            ):
                return _pkg()._regeneration_result(
                    state, ok=False, error="location_verify_failed"
                )
            location_store.promote(new_epoch)
        healthy = client.health(timeout=60.0)
        if not isinstance(healthy, dict) or healthy.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error="soft_reboot_daemon_timeout",
            )
        identity = identity_store.load()
        pending_boot = (
            identity.get("pending") if isinstance(identity, Mapping) else None
        )
        active_boot = (
            identity.get("active") if isinstance(identity, Mapping) else None
        )
        active_boot_matches = (
            isinstance(active_boot, Mapping)
            and active_boot.get("bootId") == state["target"]["bootId"]
        )
        pending_boot_matches = (
            isinstance(pending_boot, Mapping)
            and pending_boot.get("bootId") == state["target"]["bootId"]
        )
        if pending_boot_matches:
            identity_store.mark_applied(str(pending_boot["containerEpoch"]))
        elif not active_boot_matches:
            raise IdentityError(
                "device_regeneration_state_invalid",
                "boot identity target is missing after the soft reboot",
            )
        location_converged = manager.reconcile_location("converge")
        if location_converged.get("ok") is not True:
            return _pkg()._regeneration_result(
                state,
                ok=False,
                error=str(
                    location_converged.get("error")
                    or "location_convergence_failed"
                ),
                location=location_converged,
            )
        state = journal.advance("soft_rebooted")
    google_reset_pending = not _pkg()._regeneration_phase_at_least(
        state, "google_reset"
    )
    if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE and not state.get("onlineCheckinRequested"):
        state = journal.advance(str(state["phase"]), onlineCheckinRequested=True)
    if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE and not state.get("observedOnlineGsfDigest"):
        proxy = manager.reconcile_proxy_desired()
        if proxy.get("ok") is not True:
            return _pkg()._regeneration_result(state, ok=False, error="google_online_checkin_failed")
    if google_reset_pending:
        google_identity = _pkg()._regeneration_google_identity(
            manager,
            state,
            activate=True,
        )
    else:
        google_identity = _pkg()._regeneration_google_identity(
            manager,
            state,
            activate=False,
        )
        if google_identity.get("ok") is not True:
            google_identity = _pkg()._regeneration_google_identity(
                manager,
                state,
                activate=True,
            )
    if google_identity.get("ok") is not True:
        return _pkg()._regeneration_result(
            state,
            ok=False,
            error=str(
                google_identity.get("error")
                or (
                    "google_identity_rotation_failed"
                    if google_reset_pending
                    else "google_identity_rotation_unverified"
                )
            ),
            googleIdentity=google_identity,
        )
    google_runtime = _pkg()._regeneration_google_runtime_postcondition(manager, google_identity_mode)
    if google_runtime.get("ok") is not True:
        return _pkg()._regeneration_result(
            state,
            ok=False,
            error=str(
                google_runtime.get("error")
                or "google_services_runtime_not_ready"
            ),
            googleIdentity=google_identity,
            googleRuntime=google_runtime.get("googleRuntime"),
        )
    if google_reset_pending:
        updates = (
            {"observedOnlineGsfDigest": google_identity["gsfAndroidIdSha256"]}
            if google_identity_mode == GOOGLE_IDENTITY_MODE_ONLINE
            else {}
        )
        state = journal.advance("google_reset", **updates)
    if not _pkg()._regeneration_phase_at_least(state, "verified"):
        state = journal.advance("verified")
    # The verified marker cannot make volatile runtime evidence durable:
    # re-prove the identical live target and Google postconditions used by
    # committed-cleanup immediately before committing/clearing.
    verified_live = _pkg()._verify_regeneration_target_state(manager, identity_store, state)
    google_identity = verified_live["googleIdentity"]
    final_google_runtime = _pkg()._regeneration_google_runtime_postcondition(manager, google_identity_mode)
    if final_google_runtime.get("ok") is not True:
        return _pkg()._regeneration_result(
            state,
            ok=False,
            error=str(
                final_google_runtime.get("error")
                or "google_services_runtime_not_ready"
            ),
            googleIdentity=google_identity,
            googleRuntime=final_google_runtime.get("googleRuntime"),
        )
    state = journal.advance("committed")
    _pkg().SnapshotStore.record_clone_identity_commit(manager, state["transactionId"])
    identity_store.clear_regeneration_stable(str(state["transactionId"]))
    manager.clear_regeneration_restart_receipt(str(state["transactionId"]))
    journal.clear()
    return _pkg()._regeneration_success_result(
        state,
        resumed=resumed,
        google_identity=google_identity,
    )


def cmd_device_regenerate(args: argparse.Namespace) -> int:
    try:
        if args.dry_run:
            result = _pkg()._regeneration_dry_run_result(
                _pkg().RegenerationJournal(args.context).load()
            )
        else:
            result = _pkg()._execute_device_regeneration(args)
    except (IdentityError, InstanceError, LocationError, StorageError) as exc:
        result = _pkg()._regeneration_exception_result(args.context, exc)
    _pkg().print_json(result)
    return 0 if result.get("ok") else 1
