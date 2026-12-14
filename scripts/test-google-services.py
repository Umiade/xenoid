#!/usr/bin/env python3
"""Runtime-free synthetic contracts for the pinned Google services providers."""
from __future__ import annotations

import base64
import copy
from contextlib import contextmanager
from dataclasses import replace
import io
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
from typing import Any, Callable, Iterator, Mapping
from unittest import mock
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid.config import InstanceError, initialize_instance, new_instance_config  # noqa: E402
from xenoid import google_services as gs  # noqa: E402
from xenoid import backend as backend_module  # noqa: E402
from xenoid import cli as xenoid_cli  # noqa: E402
from xenoid import daemon_client as daemon_client_module  # noqa: E402


INSTANCE_ID = "11111111-2222-4333-8444-555555555555"
EXPECTED_MICROG_FINGERPRINT = "f569d2ca6dbe1c49a7443ab26c49242a793072dff48143cce9b46a8f381defb1"


def canonical_json(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def expect_error(code: str, function: Callable[..., Any], *args: Any, **kwargs: Any) -> InstanceError:
    try:
        function(*args, **kwargs)
    except (gs.GoogleServicesError, InstanceError) as error:
        assert error.code == code, (error.code, code)
        return error
    raise AssertionError(f"expected {code}")


def test_registry_and_metadata() -> None:
    registered = gs.registered_metadata_files()
    v1_path = "data/google-services/mindthegapps-13.0.0-arm64-20231025_200931.json"
    v2_path = "data/google-services/microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0.json"
    assert set(registered) == {v1_path, v2_path}
    for relative, pinned_digest in registered.items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == pinned_digest

    retired = gs.load_release_spec(ROOT, gs.MINDTHEGAPPS_RELEASE)
    assert retired.schema == gs.GOOGLE_RELEASE_SCHEMA_V1
    assert retired.provider == gs.PROVIDER_MINDTHEGAPPS
    assert retired.release == gs.MINDTHEGAPPS_RELEASE
    assert retired.availability == gs.AVAILABILITY_RETIRED_SOURCE
    assert retired.android["release"] == "13.0.0"
    assert retired.android["api"] == 33
    assert retired.android["archiveArch"] == "arm64"
    assert retired.android["runtimeAbis"] == ["arm64-v8a"]
    assert retired.android["targetProduct"] == "raven"
    assert sum(1 for row in retired.apks if row["selected"]) == 17
    assert {row["package"] for row in retired.apks if row["selected"]} >= {
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.vending",
    }
    assert retired.data_compatibility_fingerprint == retired.fingerprint

    production = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    assert production.schema == gs.GOOGLE_RELEASE_SCHEMA_V2
    assert production.provider == gs.PROVIDER_MICROG
    assert production.availability == gs.AVAILABILITY_PRODUCTION
    assert production.metadata_sha256 == registered[v2_path]
    assert production.fingerprint == EXPECTED_MICROG_FINGERPRINT
    assert gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE).fingerprint == production.fingerprint
    assert production.data_compatibility_fingerprint == production.fingerprint
    assert [component["id"] for component in production.components] == [
        "gmsCore",
        "gsfProxy",
        "playStoreSeed",
    ]
    assert production.android["setupWizardMode"] == "UNCHANGED"
    assert gs.registered_releases(selectable_only=True) == (gs.MICROG_PLAY_RELEASE,)
    registry = {item["release"]: item for item in gs.registry_public()}
    assert registry[gs.MINDTHEGAPPS_RELEASE]["availability"] == gs.AVAILABILITY_RETIRED_SOURCE
    assert registry[gs.MICROG_PLAY_RELEASE]["availability"] == gs.AVAILABILITY_PRODUCTION

    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        destination = root / v1_path
        destination.parent.mkdir(parents=True)
        destination.write_bytes((ROOT / v1_path).read_bytes() + b"\n")
        expect_error("google_services_spec_mismatch", gs.load_release_spec, root, gs.MINDTHEGAPPS_RELEASE)


def test_v2_metadata_exact_keys() -> None:
    source = json.loads(
        (ROOT / "data/google-services/microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0.json").read_bytes()
    )
    assert gs._validate_release_metadata(copy.deepcopy(source), gs.MICROG_PLAY_RELEASE) == source

    def extra_top(value: dict[str, Any]) -> None:
        value["unexpected"] = True

    def missing_top(value: dict[str, Any]) -> None:
        del value["sources"]

    def extra_android(value: dict[str, Any]) -> None:
        value["android"]["unexpected"] = True

    def missing_android(value: dict[str, Any]) -> None:
        del value["android"]["api"]

    def extra_source(value: dict[str, Any]) -> None:
        value["sources"]["microg"]["unexpected"] = True

    def missing_source(value: dict[str, Any]) -> None:
        del value["sources"]["mindthegapps"]["metadataSha256"]

    def extra_component(value: dict[str, Any]) -> None:
        value["components"][0]["unexpected"] = True

    def missing_component(value: dict[str, Any]) -> None:
        del value["components"][1]["versionCode"]

    def extra_signature(value: dict[str, Any]) -> None:
        value["signaturePolicy"]["unexpected"] = True

    def missing_signature(value: dict[str, Any]) -> None:
        del value["signaturePolicy"]["fakeSignerSha256"]

    def extra_policy_record(value: dict[str, Any]) -> None:
        value["productPolicy"]["outputs"][0]["unexpected"] = True

    def missing_policy_record(value: dict[str, Any]) -> None:
        del value["productPolicy"]["inputs"][0]["sha256"]

    def extra_core_package(value: dict[str, Any]) -> None:
        value["runtimeRequirements"]["corePackages"][0]["unexpected"] = True

    def missing_core_package(value: dict[str, Any]) -> None:
        del value["runtimeRequirements"]["corePackages"][2]["privileged"]

    mutations = (
        extra_top,
        missing_top,
        extra_android,
        missing_android,
        extra_source,
        missing_source,
        extra_component,
        missing_component,
        extra_signature,
        missing_signature,
        extra_policy_record,
        missing_policy_record,
        extra_core_package,
        missing_core_package,
    )
    for mutate in mutations:
        candidate = copy.deepcopy(source)
        mutate(candidate)
        expect_error(
            "google_services_spec_mismatch",
            gs._validate_release_metadata,
            candidate,
            gs.MICROG_PLAY_RELEASE,
        )
    unknown = copy.deepcopy(source)
    unknown["schema"] = "dev.xenoid.google-release/v999"
    expect_error(
        "google_services_spec_mismatch",
        gs._validate_release_metadata,
        unknown,
        gs.MICROG_PLAY_RELEASE,
    )


def test_config_pairs_and_retired_resolution() -> None:
    default = new_instance_config("test", INSTANCE_ID)
    assert default.google_services_provider == gs.PROVIDER_MICROG
    assert default.google_services_release == gs.MICROG_PLAY_RELEASE
    assert default.auto_build_runtime_image is True
    for provider, release in (
        (gs.PROVIDER_NONE, gs.PROVIDER_NONE),
        (gs.PROVIDER_MICROG, gs.MICROG_PLAY_RELEASE),
        (gs.PROVIDER_MINDTHEGAPPS, gs.MINDTHEGAPPS_RELEASE),
    ):
        configured = new_instance_config(
            "test",
            INSTANCE_ID,
            {
                "google_services_provider": provider,
                "google_services_release": release,
            },
        )
        assert (configured.google_services_provider, configured.google_services_release) == (provider, release)

    for provider, release in (
        (gs.PROVIDER_MICROG, gs.PROVIDER_NONE),
        (gs.PROVIDER_MINDTHEGAPPS, gs.PROVIDER_NONE),
        (gs.PROVIDER_NONE, gs.MICROG_PLAY_RELEASE),
        (gs.PROVIDER_NONE, gs.MINDTHEGAPPS_RELEASE),
        (gs.PROVIDER_MINDTHEGAPPS, gs.MICROG_PLAY_RELEASE),
        ("other", "latest"),
    ):
        expect_error(
            "google_services_spec_mismatch",
            new_instance_config,
            "test",
            INSTANCE_ID,
            {
                "google_services_provider": provider,
                "google_services_release": release,
            },
        )

    retired = new_instance_config(
        "test",
        INSTANCE_ID,
        {
            "google_services_provider": gs.PROVIDER_MINDTHEGAPPS,
            "google_services_release": gs.MINDTHEGAPPS_RELEASE,
            "auto_build_runtime_image": True,
        },
    )
    expect_error(
        "google_services_release_retired",
        gs.resolve_google_runtime_spec,
        SimpleNamespace(project_root=ROOT),
        retired,
        "contract",
        require_assets=False,
    )
    assert gs.MINDTHEGAPPS_RELEASE not in gs.registered_releases(selectable_only=True)



def test_initialize_defaults_and_explicit_disable() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-init-contract-") as temporary:
        root = Path(temporary) / "project"
        state = Path(temporary) / "state"
        (root / "src" / "xenoid").mkdir(parents=True)
        template = ROOT / "examples" / "config-macos-colima.json"

        _, default_cfg, _ = initialize_instance(
            "default-gms",
            project_root=root,
            state_home=state,
            template_path=template,
        )
        assert (
            default_cfg.google_services_provider,
            default_cfg.google_services_release,
        ) == (gs.PROVIDER_MICROG, gs.MICROG_PLAY_RELEASE)

        no_google = {
            "google_services_provider": gs.PROVIDER_NONE,
            "google_services_release": gs.PROVIDER_NONE,
        }
        _, disabled_cfg, _ = initialize_instance(
            "no-gms",
            project_root=root,
            state_home=state,
            template_path=template,
            overrides=no_google,
        )
        assert (
            disabled_cfg.google_services_provider,
            disabled_cfg.google_services_release,
        ) == (gs.PROVIDER_NONE, gs.PROVIDER_NONE)

        _, cloned_disabled, _ = initialize_instance(
            "cloned-no-gms",
            project_root=root,
            state_home=state,
            from_instance="default-gms",
            overrides=no_google,
        )
        assert (
            cloned_disabled.google_services_provider,
            cloned_disabled.google_services_release,
        ) == (gs.PROVIDER_NONE, gs.PROVIDER_NONE)

def test_archive_path_rules() -> None:
    assert gs._safe_member_name("system/product/priv-app/GmsCore/GmsCore.apk") == (
        "system",
        "product",
        "priv-app",
        "GmsCore",
        "GmsCore.apk",
    )
    for unsafe in (
        "",
        "/absolute",
        "../escape",
        "system/../escape",
        "system//escape",
        "system\\escape",
        "system/./escape",
        "nul\x00name",
        "e\u0301/name",
        "a/" + "b" * 256,
        "a" * 1025,
    ):
        expect_error("google_services_asset_invalid", gs._safe_member_name, unsafe)


def test_certificate_rules() -> None:
    der = b"synthetic certificate bytes"
    encoded = base64.b64encode(der).decode("ascii")
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + encoded
        + "\n-----END CERTIFICATE-----\n"
    ).encode("ascii")
    assert gs._parse_pem(pem, hashlib.sha256(der).hexdigest()) == der
    expect_error("google_services_asset_invalid", gs._parse_pem, pem, "0" * 64)
    expect_error(
        "google_services_asset_invalid",
        gs._parse_pem,
        pem + pem,
        hashlib.sha256(der).hexdigest(),
    )
    expect_error(
        "google_services_asset_invalid",
        gs._parse_pem,
        b"x" * (16 * 1024 + 1),
        hashlib.sha256(der).hexdigest(),
    )


def test_safe_source_copy() -> None:
    with tempfile.TemporaryDirectory() as raw:
        root = Path(raw)
        source = root / "source.bin"
        source.write_bytes(b"pinned payload")
        destination = root / "destination.bin"
        size, digest = gs._copy_regular_source(source, destination)
        assert size == len(b"pinned payload")
        assert digest == hashlib.sha256(b"pinned payload").hexdigest()
        assert destination.read_bytes() == b"pinned payload"
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
        link = root / "source-link.bin"
        link.symlink_to(source)
        expect_error(
            "google_services_asset_invalid",
            gs._copy_regular_source,
            link,
            root / "linked-copy.bin",

        )

class FakeDownloadResponse:
    def __init__(
        self,
        payload: bytes,
        *,
        final_url: str = "https://release-assets.githubusercontent.com/pinned",
        status: int = 200,
    ):
        self._stream = io.BytesIO(payload)
        self._final_url = final_url
        self._status = status
        self.headers = {"Content-Length": str(len(payload))}

    def __enter__(self) -> "FakeDownloadResponse":
        return self

    def __exit__(self, *_: Any) -> None:
        return None

    def geturl(self) -> str:
        return self._final_url

    def getcode(self) -> int:
        return self._status

    def read(self, size: int) -> bytes:
        return self._stream.read(size)


def test_pinned_asset_download() -> None:
    payload = b"pinned automatic download payload\n"
    digest = hashlib.sha256(payload).hexdigest()
    with tempfile.TemporaryDirectory(prefix="xenoid-download-contract-") as raw:
        root = Path(raw)
        destination = root / "asset.bin"
        with mock.patch.object(
            gs.urllib.request,
            "urlopen",
            return_value=FakeDownloadResponse(payload),
        ):
            gs._download_pinned_asset(
                gs.MICROG_GMSCORE_DOWNLOAD_URL,
                destination,
                expected_size=len(payload),
                expected_sha256=digest,
            )
        assert destination.read_bytes() == payload
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600

        mismatch = root / "mismatch.bin"
        with mock.patch.object(
            gs.urllib.request,
            "urlopen",
            return_value=FakeDownloadResponse(payload),
        ):
            expect_error(
                "google_services_asset_download_failed",
                gs._download_pinned_asset,
                gs.MICROG_GMSCORE_DOWNLOAD_URL,
                mismatch,
                expected_size=len(payload),
                expected_sha256="0" * 64,
            )
        assert not mismatch.exists()

        downgraded = root / "downgraded.bin"
        with mock.patch.object(
            gs.urllib.request,
            "urlopen",
            return_value=FakeDownloadResponse(
                payload,
                final_url="http://release-assets.githubusercontent.com/pinned",
            ),
        ):
            expect_error(
                "google_services_asset_download_failed",
                gs._download_pinned_asset,
                gs.MICROG_GMSCORE_DOWNLOAD_URL,
                downgraded,
                expected_size=len(payload),
                expected_sha256=digest,
            )
        assert not downgraded.exists()

        existing = root / "existing.bin"
        existing.write_bytes(b"operator data")
        with mock.patch.object(
            gs.urllib.request,
            "urlopen",
            return_value=FakeDownloadResponse(payload),
        ):
            expect_error(
                "google_services_asset_download_failed",
                gs._download_pinned_asset,
                gs.MICROG_GMSCORE_DOWNLOAD_URL,
                existing,
                expected_size=len(payload),
                expected_sha256=digest,
            )
        assert existing.read_bytes() == b"operator data"


def test_automatic_asset_acquisition_flow() -> None:
    spec = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    source_spec = gs.load_release_spec(ROOT, gs.MINDTHEGAPPS_RELEASE)
    with tempfile.TemporaryDirectory(
        prefix="xenoid-acquisition-contract-"
    ) as raw:
        root = Path(raw)

        def fake_download(
            _url: str,
            destination: Path,
            **_: Any,
        ) -> None:
            destination.write_bytes(b"downloaded")
            destination.chmod(0o600)

        with (
            mock.patch.object(
                gs,
                "_asset_set_ready",
                side_effect=(False, False, False, False),
            ),
            mock.patch.object(
                gs,
                "load_release_spec",
                return_value=source_spec,
            ),
            mock.patch.object(
                gs,
                "_download_pinned_asset",
                side_effect=fake_download,
            ) as download,
            mock.patch.object(gs, "import_mindthegapps") as import_mtg,
            mock.patch.object(gs, "import_microg") as import_microg,
            mock.patch.object(gs, "quick_validate_assets"),
        ):
            result = gs.ensure_google_services_assets(root, spec)

        assert result["ok"] is True
        assert result["downloaded"] is True
        assert download.call_count == 4
        urls = [call.args[0] for call in download.call_args_list]
        assert str(source_spec.metadata["source"]["zipUrl"]) in urls
        assert str(source_spec.metadata["source"]["certificateUrl"]) in urls
        assert gs.MICROG_GMSCORE_DOWNLOAD_URL in urls
        assert gs.MICROG_GSFPROXY_DOWNLOAD_URL in urls
        import_mtg.assert_called_once()
        import_microg.assert_called_once()
        parent = root / ".xenoid" / "artifacts" / "google-services"
        assert not list(parent.glob(".acquire-*"))



def synthetic_v2_spec() -> tuple[gs.ReleaseSpec, dict[str, bytes], dict[str, bytes]]:
    base = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    metadata = copy.deepcopy(dict(base.metadata))
    component_payloads = {
        "gmsCore": b"synthetic official microG GmsCore bytes\n",
        "gsfProxy": b"synthetic official GsfProxy bytes\n",
        "playStoreSeed": b"synthetic Google-signed Phonesky seed bytes\n",
    }
    for component in metadata["components"]:
        payload = component_payloads[component["id"]]
        component["size"] = len(payload)
        component["sha256"] = hashlib.sha256(payload).hexdigest()
    policy_payloads: dict[str, bytes] = {}
    for record in metadata["productPolicy"]["outputs"]:
        relative = str(record["path"]).lstrip("/")
        payload = (f"<synthetic-policy path={relative!r} />\n").encode("utf-8")
        policy_payloads[relative] = payload
        record["sha256"] = hashlib.sha256(payload).hexdigest()
    fingerprint = hashlib.sha256(canonical_json(metadata)).hexdigest()
    return (
        replace(
            base,
            metadata=metadata,
            fingerprint=fingerprint,
            data_compatibility_fingerprint=fingerprint,
        ),
        component_payloads,
        policy_payloads,
    )


def synthetic_source_dependency(spec: gs.ReleaseSpec) -> dict[str, Any]:
    return {
        "release": gs.MINDTHEGAPPS_RELEASE,
        "metadataSha256": gs.load_release_spec(ROOT, gs.MINDTHEGAPPS_RELEASE).metadata_sha256,
        "importManifestSha256": "a" * 64,
        "archivePath": gs.PHONESKY_ARCHIVE_PATH,
        "memberSha256": str(spec.component("playStoreSeed")["sha256"]),
    }


@contextmanager
def v2_asset_fixture() -> Iterator[tuple[Path, gs.ReleaseSpec, dict[str, bytes], Path, dict[str, Any]]]:
    spec, component_payloads, _ = synthetic_v2_spec()
    dependency = synthetic_source_dependency(spec)
    with tempfile.TemporaryDirectory(prefix="xenoid-google-assets-contract-") as raw:
        root = Path(raw)
        directory = gs.asset_directory(root, spec.release)
        directory.mkdir(parents=True, mode=0o700)
        directory.chmod(0o700)
        paths = gs.asset_paths(root, spec)
        for component_id in ("gmsCore", "gsfProxy"):
            paths[component_id].write_bytes(component_payloads[component_id])
            paths[component_id].chmod(0o600)
        with mock.patch.object(gs, "_mindthegapps_source_dependency", return_value=dependency):
            manifest = gs._expected_import_manifest_v2(root, spec)
        paths["manifest"].write_bytes(canonical_json(manifest))
        paths["manifest"].chmod(0o600)
        with mock.patch.object(gs, "_mindthegapps_source_dependency", return_value=dependency):
            yield root, spec, component_payloads, directory, manifest


def rewrite_manifest(path: Path, manifest: Mapping[str, Any]) -> None:
    path.write_bytes(canonical_json(manifest))
    path.chmod(0o600)


def expect_v2_asset_failure(mutate: Callable[[Path, gs.ReleaseSpec, dict[str, bytes], Path, dict[str, Any]], None]) -> None:
    with v2_asset_fixture() as fixture:
        root, spec, component_payloads, directory, manifest = fixture
        mutate(root, spec, component_payloads, directory, manifest)
        expect_error("google_services_asset_invalid", gs.quick_validate_assets, root, spec)


def test_v2_quick_asset_validation() -> None:
    with v2_asset_fixture() as fixture:
        root, spec, component_payloads, _, _ = fixture
        result = gs.quick_validate_assets(root, spec)
        assert result["ok"] is True
        assert result["componentSizes"] == {
            "gmsCore": len(component_payloads["gmsCore"]),
            "gsfProxy": len(component_payloads["gsfProxy"]),
        }
    spec, _, _ = synthetic_v2_spec()
    with tempfile.TemporaryDirectory(prefix="xenoid-google-assets-missing-contract-") as raw:
        expect_error("google_services_assets_missing", gs.quick_validate_assets, Path(raw), spec)


    def missing_component(root: Path, spec: gs.ReleaseSpec, *_: Any) -> None:
        gs.asset_paths(root, spec)["gmsCore"].unlink()

    def wrong_component_name(root: Path, spec: gs.ReleaseSpec, *_: Any) -> None:
        gs.asset_paths(root, spec)["gsfProxy"].rename(gs.asset_directory(root, spec.release) / "wrong-gsfproxy.apk")

    def extra_component(_root: Path, _spec: gs.ReleaseSpec, _payloads: dict[str, bytes], directory: Path, _manifest: dict[str, Any]) -> None:
        extra = directory / "unexpected-component.apk"
        extra.write_bytes(b"unexpected")
        extra.chmod(0o600)

    def size_mismatch(root: Path, spec: gs.ReleaseSpec, *_: Any) -> None:
        path = gs.asset_paths(root, spec)["gmsCore"]
        path.write_bytes(path.read_bytes() + b"x")
        path.chmod(0o600)

    def hash_mismatch(root: Path, spec: gs.ReleaseSpec, *_: Any) -> None:
        path = gs.asset_paths(root, spec)["gsfProxy"]
        payload = bytearray(path.read_bytes())
        payload[0] ^= 1
        path.write_bytes(payload)
        path.chmod(0o600)

    def unsafe_directory(_root: Path, _spec: gs.ReleaseSpec, _payloads: dict[str, bytes], directory: Path, _manifest: dict[str, Any]) -> None:
        directory.chmod(0o755)

    def unsafe_file(root: Path, spec: gs.ReleaseSpec, *_: Any) -> None:
        gs.asset_paths(root, spec)["gmsCore"].chmod(0o644)

    def unsafe_file_symlink(root: Path, spec: gs.ReleaseSpec, *_: Any) -> None:
        path = gs.asset_paths(root, spec)["gmsCore"]
        path.unlink()
        target = root / "outside-gmscore.apk"
        target.write_bytes(b"outside")
        target.chmod(0o600)
        path.symlink_to(target)

    def unsafe_directory_symlink(_root: Path, spec: gs.ReleaseSpec, _payloads: dict[str, bytes], directory: Path, _manifest: dict[str, Any]) -> None:
        target = directory.parent / f"{spec.release}.real"
        directory.rename(target)
        directory.symlink_to(target, target_is_directory=True)


    for mutate in (
        missing_component,
        wrong_component_name,
        extra_component,
        size_mismatch,
        hash_mismatch,
        unsafe_directory,
        unsafe_file,
        unsafe_file_symlink,
        unsafe_directory_symlink,
    ):
        expect_v2_asset_failure(mutate)

    for field, wrong in (
        ("release", "wrong-source-release"),
        ("importManifestSha256", "b" * 64),
        ("memberSha256", "c" * 64),
    ):
        def source_mismatch(
            root: Path,
            spec: gs.ReleaseSpec,
            _payloads: dict[str, bytes],
            _directory: Path,
            manifest: dict[str, Any],
            field: str = field,
            wrong: str = wrong,
        ) -> None:
            candidate = copy.deepcopy(manifest)
            candidate["sourceDependencies"][0][field] = wrong
            rewrite_manifest(gs.asset_paths(root, spec)["manifest"], candidate)

        expect_v2_asset_failure(source_mismatch)


def test_import_microg_filename_validation() -> None:
    for gmscore_name, gsfproxy_name in (
        ("wrong-gmscore.apk", gs.MICROG_GSFPROXY_BASENAME),
        (gs.MICROG_GMSCORE_BASENAME, "wrong-gsfproxy.apk"),
    ):
        with tempfile.TemporaryDirectory(prefix="xenoid-google-import-name-contract-") as raw:
            root = Path(raw)
            expect_error(
                "google_services_asset_invalid",
                gs.import_microg,
                root,
                root / gmscore_name,
                root / gsfproxy_name,
            )
            assert not gs.asset_directory(root, gs.MICROG_PLAY_RELEASE).exists()
            assert not (root / ".xenoid").exists()


def test_binding_transitions() -> None:
    spec = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    identity = gs.expected_binding_identity(spec)
    assert (identity["provider"], identity["release"]) == (gs.PROVIDER_MICROG, gs.MICROG_PLAY_RELEASE)
    pending = {**identity, "state": "pending", "source": "explicit"}
    committed = {**identity, "state": "committed", "source": "explicit"}
    assert gs.binding_matches(pending, spec)
    store = object.__new__(gs.GoogleBindingStore)
    store.context = SimpleNamespace(instance_id=INSTANCE_ID)
    store.load = lambda: committed
    first_gsf = store.regeneration_gsf_android_id("1" * 32)
    assert first_gsf == store.regeneration_gsf_android_id("1" * 32)
    assert first_gsf != store.regeneration_gsf_android_id("2" * 32)
    assert first_gsf.isdigit() and 0 < int(first_gsf) <= (1 << 63) - 1
    assert gs.transition_decision(
        spec,
        None,
        freshness_known=True,
        fresh=True,
        legacy_actual_none=False,
    )["transition"] == "fresh"
    assert gs.transition_decision(
        spec,
        pending,
        freshness_known=True,
        fresh=False,
        legacy_actual_none=False,
    )["transition"] == "resume"
    assert gs.transition_decision(
        spec,
        committed,
        freshness_known=True,
        fresh=False,
        legacy_actual_none=False,
    )["transition"] == "reuse"
    expect_error(
        "google_services_freshness_unknown",
        gs.transition_decision,
        spec,
        None,
        freshness_known=False,
        fresh=False,
        legacy_actual_none=False,
    )
    expect_error(
        "google_services_new_instance_required",
        gs.transition_decision,
        spec,
        None,
        freshness_known=True,
        fresh=False,
        legacy_actual_none=False,
    )
    disabled_identity = gs.expected_binding_identity(None)
    assert disabled_identity["specSha256"] == gs.disabled_runtime_spec_fingerprint()
    disabled = {**disabled_identity, "state": "committed", "source": "explicit"}
    expect_error(
        "google_services_new_instance_required",
        gs.transition_decision,
        spec,
        disabled,
        freshness_known=True,
        fresh=False,
        legacy_actual_none=False,
    )
    expect_error(
        "google_services_new_instance_required",
        gs.transition_decision,
        None,
        committed,
        freshness_known=True,
        fresh=False,
        legacy_actual_none=False,
    )
    assert gs.transition_decision(
        None,
        None,
        freshness_known=True,
        fresh=False,
        legacy_actual_none=True,
    )["transition"] == "legacy-none"


def set_tree_metadata(root: Path) -> None:
    candidates = [root, *root.rglob("*")]
    for path in sorted((item for item in candidates if item.is_dir()), key=lambda item: len(item.parts), reverse=True):
        path.chmod(0o755)
        os.utime(path, ns=(0, 0), follow_symlinks=False)
    for path in (item for item in candidates if item.is_file()):
        path.chmod(0o644)
        os.utime(path, ns=(0, 0), follow_symlinks=False)


def write_context_manifest(context: Path) -> None:
    entries = []
    for path in sorted(
        (candidate for candidate in context.rglob("*") if candidate.name != "context-manifest.json"),
        key=lambda candidate: candidate.relative_to(context).as_posix().encode("utf-8"),
    ):
        relative = path.relative_to(context).as_posix()
        if path.is_dir():
            entries.append({"path": relative, "type": "directory", "mode": "0755", "size": 0, "sha256": None})
        else:
            payload = path.read_bytes()
            entries.append(
                {
                    "path": relative,
                    "type": "file",
                    "mode": "0644",
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
            )
    manifest = {"schema": "dev.xenoid.runtime-context/v1", "entries": entries}
    target = context / "context-manifest.json"
    target.write_bytes(canonical_json(manifest))
    target.chmod(0o644)
    os.utime(target, ns=(0, 0), follow_symlinks=False)


def test_canonical_v2_runtime_context_copy() -> None:
    spec, component_payloads, policy_payloads = synthetic_v2_spec()
    files: dict[str, bytes] = {
        str(spec.component(component_id)["runtimePath"]).lstrip("/"): component_payloads[component_id]
        for component_id in ("gmsCore", "gsfProxy", "playStoreSeed")
    }
    files.update(policy_payloads)
    expected_components = {
        "system/product/priv-app/GmsCore/GmsCore.apk",
        "system/product/priv-app/GsfProxy/GsfProxy.apk",
        "system/product/priv-app/Phonesky/Phonesky.apk",
    }
    expected_policy = {str(item["path"]).lstrip("/") for item in spec.product_policy["outputs"]}
    assert {path for path in files if path.endswith(".apk")} == expected_components
    assert set(policy_payloads) == expected_policy
    assert len(files) == 7
    assert all("SetupWizard" not in path and "GoogleServicesFramework" not in path for path in files)

    directories: set[str] = set()
    for relative in files:
        parts = relative.split("/")[:-1]
        directories.update("/".join(parts[:length]) for length in range(1, len(parts) + 1))

    with tempfile.TemporaryDirectory(prefix="xenoid-google-context-contract-") as raw:
        context = Path(raw)
        payload_root = context / "payload" / "google-services"
        for relative, payload in files.items():
            target = payload_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        props = context / "payload" / "props" / "system_build.prop"
        props.parent.mkdir(parents=True)
        props.write_text("ro.product.xenoid.google_provider=microg\n", encoding="utf-8")
        dockerfile = context / "Dockerfile"
        label_lines = [f'LABEL {key}="{value}"' for key, value in sorted(spec.labels.items())]
        docker_text = (
            "\n".join(label_lines)
            + "\nCOPY --chown=0:0 payload/google-services/ /\n"
            + "COPY payload/xenoid-daemon.apk /data/local/tmp/xenoid-daemon.apk\n"
        )
        dockerfile.write_text(docker_text, encoding="utf-8")
        set_tree_metadata(context)
        write_context_manifest(context)

        stage = gs.StageHandle(
            root=context,
            tree=payload_root,
            token="0" * 32,
            file_manifest={
                relative: {
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size": len(payload),
                    "mode": 0o644,
                    "mtimeUtc": 0,
                }
                for relative, payload in files.items()
            },
            directory_manifest={relative: {"mode": 0o755, "mtimeUtc": 0} for relative in directories},
            metadata_digest="1" * 64,
        )
        result = gs.verify_context_copy(context, spec, stage)
        assert result == {
            "ok": True,
            "specSha256": spec.fingerprint,
            "stageMetadataSha256": "1" * 64,
            "files": 7,
        }
        for relative in files:
            target = payload_root / relative
            assert target.stat().st_mtime_ns == 0
            assert stat.S_IMODE(target.stat().st_mode) == 0o644

        props.write_text("ro.setupwizard.mode=UNCHANGED\n", encoding="utf-8")
        props.chmod(0o644)
        os.utime(props, ns=(0, 0), follow_symlinks=False)
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage)
        props.write_text("ro.product.xenoid.google_provider=microg\n", encoding="utf-8")
        props.chmod(0o644)
        os.utime(props, ns=(0, 0), follow_symlinks=False)

        dockerfile.write_text(docker_text + "COPY --chown=0:0 payload/google-services/ /\n", encoding="utf-8")
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage)
        key, value = next(iter(spec.labels.items()))
        dockerfile.write_text(docker_text.replace(f'{key}="{value}"', f'{key}="wrong"'), encoding="utf-8")
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage)
        dockerfile.write_text(docker_text, encoding="utf-8")

        legacy = payload_root / "system/product/priv-app/SetupWizard/SetupWizard.apk"
        legacy.parent.mkdir(parents=True)
        legacy.write_bytes(b"legacy payload must not be accepted")
        legacy.chmod(0o644)
        os.utime(legacy, ns=(0, 0), follow_symlinks=False)
        legacy.parent.chmod(0o755)
        os.utime(legacy.parent, ns=(0, 0), follow_symlinks=False)
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage)


def _acceptance_validator_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "validate_google_services_release_acceptance",
        ROOT / "scripts" / "validate-google-services-release-acceptance.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _identity_fixture() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    spec_sha = hashlib.sha256(b"spec").hexdigest()
    runtime_input = hashlib.sha256(b"runtime-input").hexdigest()
    image_id = "sha256:" + hashlib.sha256(b"image").hexdigest()
    data_uuid = "11111111-2222-4333-8444-555555555555"
    binding_sha = hashlib.sha256(b"binding").hexdigest()
    components_sha = hashlib.sha256(b"components").hexdigest()
    evidence = {
        "specSha256": spec_sha,
        "runtimeInputSha256": runtime_input,
        "imageId": image_id,
        "freshData": {"dataUuid": data_uuid},
    }
    pass_item = {
        "pass": True,
        "containerId": "ab" * 32,
        "dataUuid": data_uuid,
        "bindingSha256": binding_sha,
        "runtimeInputSha256": runtime_input,
        "imageId": image_id,
        "effectiveComponentsSha256": components_sha,
        "noBuild": True,
        "noRecreate": True,
    }
    smoke = {
        "specSha256": spec_sha,
        "runtimeInputSha256": runtime_input,
        "noOpPasses": [dict(pass_item), dict(pass_item)],
    }
    repro = {
        "inputSha256A": runtime_input,
        "inputSha256B": runtime_input,
        "imageIdA": image_id,
        "imageIdB": image_id,
    }
    return evidence, smoke, repro


def test_release_acceptance_identity_bindings() -> None:
    validator = _acceptance_validator_module()
    evidence, smoke, repro = _identity_fixture()
    validator._validate_identity_bindings(evidence, smoke, repro)

    def expect_mismatch(mutate: Callable[[], None]) -> None:
        nonlocal evidence, smoke, repro
        evidence, smoke, repro = _identity_fixture()
        mutate()
        try:
            validator._validate_identity_bindings(evidence, smoke, repro)
        except validator.AcceptanceError:
            return
        raise AssertionError("identity mismatch accepted")

    def set_smoke(field: str, value: Any) -> None:
        smoke["specSha256" if field == "spec" else "runtimeInputSha256"] = value

    expect_mismatch(lambda: set_smoke("spec", hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: set_smoke("runtime", hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: repro.__setitem__("inputSha256B", hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: repro.__setitem__("imageIdA", "sha256:" + hashlib.sha256(b"other").hexdigest()))

    def mutate_noop(field: str, value: Any) -> None:
        smoke["noOpPasses"][1][field] = value

    expect_mismatch(lambda: mutate_noop("runtimeInputSha256", hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: mutate_noop("imageId", "sha256:" + hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: mutate_noop("dataUuid", "99999999-9999-4999-8999-999999999999"))
    expect_mismatch(lambda: mutate_noop("containerId", "cd" * 32))
    expect_mismatch(lambda: mutate_noop("bindingSha256", hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: mutate_noop("effectiveComponentsSha256", hashlib.sha256(b"other").hexdigest()))
    expect_mismatch(lambda: smoke.__setitem__("noOpPasses", smoke["noOpPasses"][:1]))



def test_google_identity_response_contract() -> None:
    digest = hashlib.sha256(b"identity").hexdigest()
    good = {
        "ok": True,
        "schema": daemon_client_module.GOOGLE_IDENTITY_SCHEMA,
        "advertisingIdSha256": digest,
        "gsfAndroidIdPresent": True,
        "gsfAndroidIdSha256": digest,
        "offlineSeeded": True,
    }
    assert daemon_client_module._validated_google_identity(good) == good
    absent = {
        **good,
        "gsfAndroidIdPresent": False,
        "gsfAndroidIdSha256": None,
        "offlineSeeded": False,
    }
    assert daemon_client_module._validated_google_identity(absent) == absent
    malformed = {**good, "advertisingIdSha256": "not-a-digest"}
    assert daemon_client_module._validated_google_identity(malformed)["error"] == (
        "daemon_response_invalid"
    )
    malformed_seed = {**good, "offlineSeeded": "true"}
    assert daemon_client_module._validated_google_identity(malformed_seed)["error"] == (
        "daemon_response_invalid"
    )
    inconsistent_seed = {
        **good,
        "gsfAndroidIdPresent": False,
        "gsfAndroidIdSha256": None,
    }
    assert daemon_client_module._validated_google_identity(inconsistent_seed)["error"] == (
        "daemon_response_invalid"
    )
    unsafe = {
        "ok": False,
        "schema": daemon_client_module.GOOGLE_IDENTITY_SCHEMA,
        "error": "secret: leaked",
    }
    assert daemon_client_module._validated_google_identity(unsafe)["error"] == (
        "daemon_response_invalid"
    )

def test_runtime_google_identity_rotation_contract() -> None:
    target = "123456789012345678"
    old_ad = hashlib.sha256(b"old-ad").hexdigest()
    new_ad = hashlib.sha256(b"new-ad").hexdigest()
    empty_ad = hashlib.sha256(
        b"00000000-0000-0000-0000-000000000000"
    ).hexdigest()
    old_gsf = hashlib.sha256(b"old-gsf").hexdigest()
    new_gsf = hashlib.sha256(target.encode("ascii")).hexdigest()
    response = {
        "ok": True,
        "advertisingIdSha256": new_ad,
        "gsfAndroidIdSha256": new_gsf,
        "offlineSeeded": True,
    }
    current = {
        "response": {
            "ok": True,
            "advertisingIdSha256": old_ad,
            "gsfAndroidIdSha256": old_gsf,
            "offlineSeeded": False,
        }
    }
    seeded_marker = {"present": False}
    activated: list[str] = []
    healed: list[float] = []

    def activate(value: str, timeout: float) -> dict[str, Any]:
        activated.append(value)
        current["response"] = dict(response)
        seeded_marker["present"] = True
        return dict(response)

    def status(timeout: float) -> dict[str, Any]:
        healed.append(timeout)
        return {
            **current["response"],
            "offlineSeeded": seeded_marker["present"],
        }

    client = SimpleNamespace(
        google_identity_status=status,
        google_identity_activate=activate,
        google_identity_inspect=lambda timeout: {
            **current["response"],
            "offlineSeeded": seeded_marker["present"],
        },
    )
    manager = SimpleNamespace(
        cfg=SimpleNamespace(google_services_provider=gs.PROVIDER_MICROG),
        context=object(),
        lease=object(),
        daemon_client=lambda timeout: client,
        _offline_google_identity_seeded=lambda: seeded_marker["present"],
    )
    state = {
        "transactionId": "3" * 32,
        "before": {
            "advertisingIdDigest": old_ad,
            "gsfAndroidIdDigest": old_gsf,
        },
    }
    binding = {"state": "committed"}
    store = SimpleNamespace(
        load=lambda: dict(binding),
        regeneration_gsf_android_id=lambda transaction: target,
    )
    with (
        mock.patch.object(xenoid_cli, "GoogleBindingStore", return_value=store),
        mock.patch.object(
            xenoid_cli, "resolve_google_runtime_spec", return_value=object()
        ),
        mock.patch.object(xenoid_cli, "binding_matches", return_value=True) as matches,
    ):
        preflight = xenoid_cli._regeneration_google_preflight(
            manager, state["transactionId"]
        )
        rotated = xenoid_cli._regeneration_google_identity(
            manager, state, activate=True
        )
        observed = xenoid_cli._regeneration_google_identity(
            manager, state, activate=False
        )
        resumed = xenoid_cli._regeneration_google_identity(
            manager, state, activate=True
        )

        # Crash after provider DB commit but before marker replacement: matching
        # digests are not durable proof.  Passive inspection rejects; activation
        # must run again and idempotently republish/read back the marker.
        current["response"] = dict(response)
        seeded_marker["present"] = False
        unpublished = xenoid_cli._regeneration_google_identity(
            manager, state, activate=False
        )
        republished = xenoid_cli._regeneration_google_identity(
            manager, state, activate=True
        )

        current["response"]["advertisingIdSha256"] = empty_ad
        limited = xenoid_cli._regeneration_google_identity(
            manager, state, activate=False
        )
        current["response"]["advertisingIdSha256"] = old_ad
        unchanged = xenoid_cli._regeneration_google_identity(
            manager, state, activate=False
        )

        binding["state"] = "pending"
        pending_preflight = xenoid_cli._regeneration_google_preflight(
            manager, state["transactionId"]
        )
        binding["state"] = "committed"
        matches.return_value = False
        incompatible_preflight = xenoid_cli._regeneration_google_preflight(
            manager, state["transactionId"]
        )

    assert preflight == {"ok": True}
    assert healed == [60.0]
    assert activated == [target, target]
    assert rotated["ok"] is True and observed["ok"] is True and resumed["ok"] is True
    assert republished["ok"] is True
    assert unpublished == {
        "ok": False,
        "error": "google_identity_rotation_unverified",
    }
    assert target not in json.dumps(rotated)
    for rejected in (limited, unchanged):
        assert rejected == {
            "ok": False,
            "error": "google_identity_rotation_unverified",
        }
    assert pending_preflight == {
        "ok": False,
        "error": "google_services_runtime_not_ready",
    }
    assert incompatible_preflight == {
        "ok": False,
        "error": "google_services_new_instance_required",
    }

    manager.cfg.google_services_provider = gs.PROVIDER_NONE
    skipped = xenoid_cli._regeneration_google_identity(
        manager, state, activate=True
    )
    assert skipped["ok"] is True and skipped["skipped"] is True
    skipped_preflight = xenoid_cli._regeneration_google_preflight(
        manager, state["transactionId"]
    )
    assert skipped_preflight["ok"] is True and skipped_preflight["skipped"] is True

    manager.cfg.google_services_provider = gs.PROVIDER_MINDTHEGAPPS
    unsupported = xenoid_cli._regeneration_google_identity(
        manager, state, activate=True
    )
    assert unsupported == {
        "ok": False,
        "error": "google_identity_rotation_unsupported",
    }
    unsupported_preflight = xenoid_cli._regeneration_google_preflight(
        manager, state["transactionId"]
    )
    assert unsupported_preflight == unsupported


def test_offline_identity_downgrades_cloud_messaging() -> None:
    online = backend_module._google_identity_capability_model(
        gs.PROVIDER_MICROG,
        "ready",
        offline_identity_seeded=False,
    )
    offline = backend_module._google_identity_capability_model(
        gs.PROVIDER_MICROG,
        "ready",
        offline_identity_seeded=True,
    )
    assert "cloudMessaging" in online["requiredCapabilities"]
    assert "cloudMessaging" not in offline["requiredCapabilities"]
    assert offline["capabilities"]["cloudMessaging"] == {
        "scope": "runtime-release",
        "runtimeState": "unsupported",
        "releaseState": "unsupported",
        "evidence": "offline-checkin-disabled",
    }

    manager = object.__new__(backend_module.RuntimeManager)
    observed_processes: list[str] = []

    def process_identity(process: str) -> tuple[int, int]:
        observed_processes.append(process)
        return (123, 456)

    manager._microg_process_identity = process_identity
    manager._microg_exit_history = lambda packages, deadline: {
        "ok": True,
        "code": None,
        "detail": None,
    }
    stability = manager._microg_process_stability({}, 0.0)
    assert stability["ok"] is True
    assert observed_processes[:2] == [
        "com.google.android.gms",
        "com.google.android.gms",
    ]


def test_apk_signer_history_uses_bounded_runner() -> None:
    observed: dict[str, Any] = {}

    def runner(
        command: list[str],
        *,
        capture: bool,
        timeout: float,
    ) -> SimpleNamespace:
        observed.update(command=command, capture=capture, timeout=timeout)
        return SimpleNamespace(
            returncode=0,
            stdout=(
                "Signer #1 certificate SHA-256 digest: "
                + "a" * 64
                + "\nSource Stamp Signer certificate SHA-256 digest: "
                + "c" * 64
                + "\n"
            ),
        )

    manager = object.__new__(backend_module.RuntimeManager)
    with (
        mock.patch.object(backend_module, "which", return_value="/apksigner"),
        mock.patch.object(backend_module, "run", side_effect=runner),
    ):
        history = manager._apk_signer_history(b"apk")
    assert history == ["a" * 64]
    assert observed["capture"] is True
    assert observed["timeout"] == 120

def test_updated_system_component_uses_public_flag() -> None:
    spec = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    component = next(
        item for item in spec.components if item["id"] == "playStoreSeed"
    )
    pinned_history = list(component["signingCertificateHistorySha256"])
    manager = object.__new__(backend_module.RuntimeManager)

    def adb_shell(args: list[str], *, timeout: float) -> str:
        if args[:2] == ["pm", "path"]:
            return "package:/data/app/com.android.vending/base.apk\n"
        if args[:4] == ["pm", "list", "packages", "-e"]:
            return "package:com.android.vending\n"
        if args[:2] == ["dumpsys", "package"]:
            return (
                f"  versionCode={int(component['versionCode']) + 1} minSdk=21 targetSdk=33\n"
                "  versionName=updated\n"
                "  flags=[ SYSTEM HAS_CODE UPDATED_SYSTEM_APP ]\n"
                "  privateFlags=[ PRIVILEGED PRODUCT ]\n"
            )
        raise AssertionError(args)

    rotated_signer = "b" * 64
    manager._adb_shell_text = adb_shell
    manager._adb_read_file_bytes = lambda *args, **kwargs: b"signed-apk"
    manager._apk_signer_history = lambda apk: pinned_history + [rotated_signer]
    record = manager._microg_component_record(spec, component)
    assert record["ok"] is True
    assert record["updatedSystemApp"] is True
    assert record["signerSha256"] == rotated_signer
    assert record["signerSha256"] != pinned_history[0]
    for history in (pinned_history, pinned_history + ["c" * 64, rotated_signer]):
        manager._apk_signer_history = lambda apk, history=history: history
        accepted = manager._microg_component_record(spec, component)
        assert accepted["ok"] is True and accepted["signerSha256"] == history[-1]
    for history in (None, [], [rotated_signer], [rotated_signer] + pinned_history,
                    pinned_history + pinned_history, pinned_history + ["not-a-digest"]):
        manager._apk_signer_history = lambda apk, history=history: history
        assert manager._microg_component_record(spec, component)["ok"] is False


def test_apksigner_chronological_lineage_and_api33_selection() -> None:
    manager = object.__new__(backend_module.RuntimeManager)
    old, middle, new = "a" * 64, "b" * 64, "c" * 64
    verify = (
        "Verified using v3.1 scheme (APK Signature Scheme v3.1): true\n"
        f"Signer (minSdkVersion=33, maxSdkVersion=2147483647) certificate SHA-256 digest: {new}\n"
        f"Signer (minSdkVersion=24, maxSdkVersion=32) certificate SHA-256 digest: {old}\n"
    )
    lineage = "\n".join(f"Signer #{i} in lineage certificate SHA-256 digest: {value}" for i, value in enumerate((old, middle, new), 1))
    for reordered in (verify, "\n".join(reversed(verify.splitlines()))):
        with mock.patch.object(backend_module, "which", return_value="apksigner"), mock.patch.object(
            backend_module, "run", side_effect=[SimpleNamespace(returncode=0, stdout=reordered), SimpleNamespace(returncode=0, stdout=lineage)]
        ):
            assert manager._apk_signer_history(b"synthetic") == [old, middle, new]
    assert manager._parse_apksigner_lineage_output("\n".join(reversed(lineage.splitlines()))) is None
    assert manager._parse_apksigner_verify_output(f"Signer #1 certificate SHA-256 digest: {old}\nSigner #2 certificate SHA-256 digest: {new}")[0] is None
    with mock.patch.object(backend_module, "which", return_value="apksigner"), mock.patch.object(
        backend_module, "run", side_effect=[SimpleNamespace(returncode=0, stdout=verify), SimpleNamespace(returncode=0, stdout=lineage.replace(new, "d" * 64))]
    ):
        assert manager._apk_signer_history(b"synthetic") is None
    future = verify.replace("minSdkVersion=33", "minSdkVersion=34").replace("maxSdkVersion=32", "maxSdkVersion=33")
    with mock.patch.object(backend_module, "which", return_value="apksigner"), mock.patch.object(
        backend_module, "run", side_effect=[SimpleNamespace(returncode=0, stdout=future), SimpleNamespace(returncode=0, stdout=lineage)]
    ):
        assert manager._apk_signer_history(b"synthetic") == [old]


def test_play_store_rollback_is_verified_and_scoped() -> None:
    spec = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    component = spec.component("playStoreSeed")
    updated = {"ok": False, "codePath": "/data/app/store/base.apk", "updatedSystemApp": True}
    factory = {"ok": True, "codePath": component["runtimePath"], "updatedSystemApp": False, "versionCode": component["versionCode"]}
    manager = object.__new__(backend_module.RuntimeManager)
    manager.cfg = SimpleNamespace(google_services_provider="microg")
    manager.google_runtime_spec = lambda *_a, **_kw: spec
    manager._owned_container_record = lambda: ({"State": {"Running": True}}, None)
    manager.adb = mock.Mock(return_value={"ok": True, "stdout": "Success\n"})
    manager._microg_component_record = mock.Mock(side_effect=[updated, factory])
    manager._device_file_sha256 = lambda _path: component["sha256"]
    assert manager.rollback_google_play_store()["rolledBack"] is True
    assert manager.adb.call_args.args[0] == ["shell", "pm", "uninstall", "com.android.vending"]
    manager._microg_component_record = mock.Mock(return_value=factory)
    manager.adb.reset_mock()
    assert manager.rollback_google_play_store()["unchanged"] is True
    assert not manager.adb.called
    manager._microg_component_record = mock.Mock(side_effect=[updated, updated])
    assert manager.rollback_google_play_store()["ok"] is False
    manager.cfg.google_services_provider = "none"
    assert manager.rollback_google_play_store()["error"] == "google_services_rollback_unsupported"
    manager.cfg.google_services_provider = "microg"
    manager._device_file_sha256 = lambda _path: "invalid"
    manager.adb.reset_mock()
    assert manager.rollback_google_play_store()["error"] == "google_services_store_factory_invalid"
    assert not manager.adb.called


def test_google_convergence_rolls_back_only_failed_store_updates() -> None:
    spec = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    bad = {
        "ok": False, "error": "google_services_runtime_not_ready",
        "components": {"playStoreSeed": {"updatedSystemApp": True, "codePath": "/data/app/store/base.apk", "signerSha256": None}},
        "checks": {"components": {"ok": False}},
    }
    manager = object.__new__(backend_module.RuntimeManager)
    manager._convergence_action_name = lambda _action: "reconcile"
    manager.google_runtime_spec = lambda *_args, **_kwargs: spec
    manager._google_binding_preflight = lambda _spec: {}
    manager._begin_google_binding = lambda *_args: {}
    manager._commit_google_binding = lambda _binding: None
    manager.google_services_bootstrap_gate = mock.Mock(side_effect=[bad, {"ok": True}])
    manager.rollback_google_play_store = mock.Mock(return_value={"ok": True, "rolledBack": True})
    assert manager.reconcile_google("reconcile")["ok"] is True
    healthy_store = {
        **bad, "components": {"playStoreSeed": {"updatedSystemApp": True, "codePath": "/data/app/store/base.apk", "signerSha256": "a" * 64, "processState": "failed"}},
        "checks": {"components": {"ok": True}, "processStability": {"ok": False, "code": "google_services_process_unstable"}},
    }
    manager.google_services_bootstrap_gate = mock.Mock(return_value=healthy_store)
    manager.rollback_google_play_store.reset_mock()
    assert manager.reconcile_google("reconcile")["ok"] is False
    assert not manager.rollback_google_play_store.called


def test_online_identity_commitment_and_cli_modes() -> None:
    old_gsf, new_gsf, old_ad, new_ad = "1" * 64, "2" * 64, "3" * 64, "4" * 64
    response = {"ok": True, "gsfAndroidIdPresent": True, "offlineSeeded": False,
                "gsfAndroidIdSha256": new_gsf, "advertisingIdSha256": new_ad}
    client = SimpleNamespace(google_identity_inspect=mock.Mock(return_value=response), google_identity_status=mock.Mock(return_value=response))
    manager = SimpleNamespace(cfg=SimpleNamespace(google_services_provider="microg"),
                              daemon_client=lambda **_kwargs: client,
                              activate_google_online_checkin=mock.Mock(return_value=response))
    state = {"googleIdentityMode": "online-checkin", "onlineCheckinRequested": True,
             "observedOnlineGsfDigest": "", "before": {"gsfAndroidIdDigest": old_gsf, "advertisingIdDigest": old_ad}}
    success = xenoid_cli._regeneration_google_identity(manager, state, activate=True)
    assert success["ok"] and success["googleIdentityMode"] == "provider-managed"
    assert manager.activate_google_online_checkin.call_count == 1
    state["observedOnlineGsfDigest"] = new_gsf
    assert xenoid_cli._regeneration_google_identity(manager, state, activate=True)["ok"]
    assert manager.activate_google_online_checkin.call_count == 1
    client.google_identity_status.return_value = {**response, "gsfAndroidIdSha256": "5" * 64}
    assert not xenoid_cli._regeneration_google_identity(manager, state, activate=True)["ok"]
    assert manager.activate_google_online_checkin.call_count == 1
    state["observedOnlineGsfDigest"] = ""
    manager.activate_google_online_checkin.return_value = {"ok": False, "error": "google_online_checkin_failed"}
    assert xenoid_cli._regeneration_google_identity(manager, state, activate=True)["error"] == "google_online_checkin_failed"
    assert not client.google_identity_inspect.called
    manager.activate_google_online_checkin.side_effect = KeyboardInterrupt
    try:
        xenoid_cli._regeneration_google_identity(manager, state, activate=True)
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("interruption was accepted")
    parser = xenoid_cli.build_parser()
    args = parser.parse_args(["device", "regenerate", "--google-identity-mode", "online-checkin"])
    assert args.google_identity_mode == "online-checkin"
    assert parser.parse_args(["device", "regenerate"]).google_identity_mode is None
    assert parser.parse_args(["google-services", "rollback-store"]).func == xenoid_cli.cmd_google_services_rollback_store
    manager.cfg.google_services_provider = "none"
    assert xenoid_cli._regeneration_google_preflight(manager, "1" * 32, "online-checkin")["ok"] is False

def test_google_signature_policy_uses_live_image() -> None:
    image_id = "sha256:" + "1" * 64
    records: dict[tuple[str, str], dict[str, Any]] = {
        ("container", "xenoid-android-test"): {"Image": image_id},
        ("image", image_id): {
            "Id": image_id,
            "Config": {
                "Labels": {
                    "dev.xenoid.runtime_schema": "1",
                    "dev.xenoid.runtime_input_sha256": "2" * 64,
                    "dev.xenoid.runtime_boot_input_sha256": "3" * 64,
                    "google.provider": "microg",
                }
            },
        },
    }
    calls: list[tuple[str, str]] = []

    def inspect(kind: str, name: str) -> tuple[dict[str, Any], None]:
        calls.append((kind, name))
        return records.get((kind, name), {}), None

    manager = SimpleNamespace(
        lease=SimpleNamespace(container_name="xenoid-android-test"),
        _inspect_docker_object=inspect,
        _container_has_lease_owner=lambda container: bool(container),
        _google_label_values=lambda: ("google.provider",),
    )
    manager._google_live_runtime_image = lambda value: (
        xenoid_cli.RuntimeManager._google_live_runtime_image(manager, value)
    )
    spec = SimpleNamespace(labels={"google.provider": "microg"})
    matcher = xenoid_cli.RuntimeManager._google_signature_runtime_image_matches
    assert matcher(manager, spec) is True
    assert calls == [
        ("container", "xenoid-android-test"),
        ("image", image_id),
    ]
    records[("image", image_id)]["Config"]["Labels"]["google.provider"] = "other"
    assert matcher(manager, spec) is False


def test_google_status_accepts_verified_live_image_without_source_assets() -> None:
    spec = gs.load_release_spec(ROOT, gs.MICROG_PLAY_RELEASE)
    image_id = "sha256:" + "1" * 64
    rootfs_id = "sha256:" + "4" * 64
    input_digest = "2" * 64
    boot_digest = "3" * 64
    image_labels = {
        backend_module._RUNTIME_SCHEMA_LABEL: "1",
        backend_module._RUNTIME_INPUT_LABEL: input_digest,
        backend_module._RUNTIME_BOOT_INPUT_LABEL: boot_digest,
        **spec.labels,
    }
    runtime_image = {
        "Id": image_id,
        "Config": {"Labels": image_labels},
    }
    container = {
        "Id": "5" * 64,
        "Image": image_id,
        "State": {"Running": True},
        "Config": {"Cmd": ["boot"], "Labels": {}},
    }
    rootfs_image = {
        "Id": rootfs_id,
        "Config": {"Labels": image_labels},
    }

    def selected_runtime_image(**_kwargs: Any) -> dict[str, Any]:
        raise gs.GoogleServicesError(
            "google_services_assets_missing",
            "source assets unavailable",
        )

    def inspect(kind: str, name: str) -> tuple[dict[str, Any], None]:
        if kind == "container":
            return container, None
        if kind == "volume":
            return {"Mountpoint": "/volume"}, None
        if kind == "image" and name == rootfs_id:
            return rootfs_image, None
        return {}, None

    manager = SimpleNamespace(
        cfg=SimpleNamespace(
            google_services_provider=gs.PROVIDER_MICROG,
            google_services_release=gs.MICROG_PLAY_RELEASE,
        ),
        context=SimpleNamespace(project_root=ROOT, instance_name="test"),
        lease=SimpleNamespace(
            container_name="xenoid-android-test",
            volume_name="xenoid-data-test",
        ),
        google_runtime_spec=lambda *_args, **_kwargs: spec,
        selected_runtime_image=selected_runtime_image,
        _google_live_runtime_image=lambda _spec: (
            {
                "imageId": image_id,
                "derivedTag": image_id,
                "inputSha256": input_digest,
                "bootInputSha256": boot_digest,
            },
            runtime_image,
        ),
        _inspect_docker_object=inspect,
        _container_has_lease_owner=lambda _container: True,
        _managed_container_labels_match=lambda _labels: True,
        _android_boot_command=lambda **_kwargs: ["boot"],
        _runtime_scope_nonce=lambda: None,
        _volume_matches_lease=lambda _volume: True,
        _engine_host_shell=lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0,
            stdout=rootfs_id + "\n",
        ),
        google_services_bootstrap_gate=lambda _spec: {
            "ok": True,
            "error": None,
            "checks": {},
            "components": {},
        },
        _offline_google_identity_seeded=lambda: False,
    )
    binding = {"state": "committed"}
    with (
        mock.patch.object(
            backend_module,
            "quick_validate_assets",
            side_effect=gs.GoogleServicesError(
                "google_services_assets_missing",
                "source assets unavailable",
            ),
        ),
        mock.patch.object(
            backend_module,
            "GoogleBindingStore",
            return_value=SimpleNamespace(load=lambda: binding),
        ),
        mock.patch.object(backend_module, "binding_matches", return_value=True),
        mock.patch.object(backend_module, "public_binding", return_value=binding),
    ):
        status = backend_module.RuntimeManager.google_services_status(
            manager,
            require_runtime=True,
        )
    assert status["ok"] is True
    assert status["ready"] is True
    assert status["hostReady"] is True
    assert status["error"] is None
    assert status["runtimeIdentity"]["imageMatch"] == "live-image"


def test_regeneration_snapshot_uses_passive_inspect_only() -> None:
    digest_ad = hashlib.sha256(b"ad").hexdigest()
    digest_gsf = hashlib.sha256(b"gsf").hexdigest()
    container_id = "1" * 64
    image_id = "sha256:" + "2" * 64
    image_input = "3" * 64
    image_boot_input = "4" * 64
    container_identity_epoch = backend_module.container_epoch(container_id)
    manager = object.__new__(backend_module.RuntimeManager)
    manager.context = SimpleNamespace(
        state_root=Path("/nonexistent"), instance_id=INSTANCE_ID
    )
    manager.lease = object()
    manager.cfg = SimpleNamespace(
        google_services_provider=gs.PROVIDER_MICROG,
        network_dns_servers=["1.1.1.1", "8.8.8.8"],
    )
    manager.ensure_instance_lease = lambda: None
    manager._owned_container_record = lambda: (
        {"Id": container_id, "Image": image_id, "State": {"Running": True}},
        None,
    )
    manager._inspect_docker_object = lambda kind, name: (
        {
            "Id": image_id,
            "Config": {
                "Labels": {
                    backend_module._RUNTIME_SCHEMA_LABEL: "1",
                    backend_module._RUNTIME_INPUT_LABEL: image_input,
                    backend_module._RUNTIME_BOOT_INPUT_LABEL: image_boot_input,
                }
            },
        },
        None,
    )
    manager._container_matches_lease = lambda *args, **kwargs: True
    manager.docker_exec = lambda *args, **kwargs: {"ok": True, "stdout": ""}
    manager.shared_protection_status = lambda: {
        "ok": True,
        "engineId": "AA:BB:CC:DD",
        "expectedDigest": "5" * 64,
    }
    manager._regeneration_digest = lambda value: "d" * 64
    observed: list[tuple[str, Any]] = []

    class PassiveClient:
        def bootstrap_status(self, timeout: float) -> dict[str, Any]:
            observed.append(("bootstrap", timeout))
            return {"ok": True, "runtimeEpoch": "c" * 64}

        def google_identity_inspect(self, timeout: float) -> dict[str, Any]:
            observed.append(("inspect", timeout))
            return {
                "ok": True,
                "schema": daemon_client_module.GOOGLE_IDENTITY_SCHEMA,
                "advertisingIdSha256": digest_ad,
                "gsfAndroidIdPresent": True,
                "gsfAndroidIdSha256": digest_gsf,
                "offlineSeeded": True,
            }

        def google_identity_status(self, timeout: float) -> dict[str, Any]:
            raise AssertionError("snapshot must not call the repairing status path")

        def google_identity_activate(self, value: str, timeout: float) -> dict[str, Any]:
            raise AssertionError("snapshot must never activate or publish")

    manager.daemon_client = lambda timeout: PassiveClient()
    binding = {
        "provider": gs.PROVIDER_MICROG,
        "release": gs.MICROG_PLAY_RELEASE,
        "specSha256": "e" * 64,
        "dataCompatibilitySha256": "f" * 64,
    }
    import xenoid.location as location_module

    with (
        mock.patch.object(
            backend_module,
            "stable_identity_digest",
            return_value="s" * 64,
        ),
        mock.patch.object(
            backend_module,
            "DeviceIdentityStore",
            return_value=SimpleNamespace(
                load=lambda: {
                    "stable": {},
                    "active": {
                        "bootId": "boot-1",
                        "containerEpoch": container_identity_epoch,
                    },
                }
            ),
        ),
        mock.patch.object(
            location_module,
            "LocationStateStore",
            return_value=SimpleNamespace(
                load=lambda: {
                    "simEpoch": 1,
                    "active": {"profileDigest": "0" * 64, "simEpoch": 1},
                }
            ),
        ),
        mock.patch.object(
            backend_module,
            "GoogleBindingStore",
            return_value=SimpleNamespace(load=lambda: dict(binding)),
        ),
    ):
        snapshot = manager.regeneration_snapshot()
    assert observed == [("bootstrap", 15.0), ("inspect", 60.0)]
    assert snapshot["advertisingIdDigest"] == digest_ad
    assert snapshot["gsfAndroidIdDigest"] == digest_gsf
    assert snapshot["protectionEngineId"] == "AA:BB:CC:DD"
    assert snapshot["protectionExpectedDigest"] == "5" * 64


def test_multi_api_and_non_raven_microg_support() -> None:
    source = json.loads(
        (ROOT / "data/google-services/microg-0.3.15.250932-phonesky-30.4.17-gsfproxy-0.1.0.json").read_bytes()
    )
    for product, api, release in (
        ("oriole", 33, "13.0.0"),
        ("panther", 35, "15.0.0"),
        ("cheetah", 35, "15.0.0"),
        ("caiman", 36, "16.0.0"),
        ("qssi", 36, "16.0.0"),
    ):
        candidate = copy.deepcopy(source)
        candidate["android"]["targetProduct"] = product
        candidate["android"]["api"] = api
        candidate["android"]["release"] = release
        assert gs._validate_release_metadata(candidate, gs.MICROG_PLAY_RELEASE) == candidate

    bad_product = copy.deepcopy(source)
    bad_product["android"]["targetProduct"] = ""
    expect_error("google_services_spec_mismatch", gs._validate_release_metadata, bad_product, gs.MICROG_PLAY_RELEASE)

    bad_api = copy.deepcopy(source)
    bad_api["android"]["api"] = 34
    bad_api["android"]["release"] = "14.0.0"
    expect_error("google_services_spec_mismatch", gs._validate_release_metadata, bad_api, gs.MICROG_PLAY_RELEASE)

    cfg = new_instance_config(
        "multi-api",
        INSTANCE_ID,
        {
            "google_services_provider": gs.PROVIDER_MICROG,
            "google_services_release": gs.MICROG_PLAY_RELEASE,
            "auto_build_runtime_image": True,
        },
    )
    for runtime_api in (33, 35, 36):
        resolved = gs.resolve_google_runtime_spec(
            SimpleNamespace(project_root=ROOT),
            cfg,
            "contract",
            require_assets=False,
            runtime_api=runtime_api,
        )
        assert resolved is not None and resolved.release == gs.MICROG_PLAY_RELEASE
    for invalid_api in (31, 34, 99, True):
        expect_error(
            "google_services_spec_mismatch",
            gs.resolve_google_runtime_spec,
            SimpleNamespace(project_root=ROOT),
            cfg,
            "contract",
            require_assets=False,
            runtime_api=invalid_api,
        )

    spec, component_payloads, _ = synthetic_v2_spec()
    dynamic_policies = {
        "system/product/etc/permissions/privapp-permissions-xenoid-microg.xml": (
            b'<?xml version="1.0" encoding="utf-8"?>\n'
            b"<permissions>\n"
            b'  <privapp-permissions package="com.google.android.gms">\n'
            b'    <permission name="android.permission.PROVIDE_REMOTE_CREDENTIALS" />\n'
            b"  </privapp-permissions>\n"
            b"</permissions>\n"
        ),
        "system/product/etc/default-permissions/default-permissions-xenoid-microg.xml": (
            b'<?xml version="1.0" encoding="utf-8"?>\n'
            b"<exceptions>\n"
            b'  <exception package="com.google.android.gms">\n'
            b'    <permission fixed="false" name="android.permission.POST_NOTIFICATIONS" />\n'
            b"  </exception>\n"
            b"</exceptions>\n"
        ),
        "system/product/etc/sysconfig/xenoid-microg.xml": (
            b'<?xml version="1.0" encoding="utf-8"?>\n'
            b"<config>\n"
            b'  <allow-in-power-save package="com.google.android.gms" />\n'
            b"</config>\n"
        ),
        "system/product/etc/microg.xml": (
            b'<?xml version="1.0" encoding="utf-8"?>\n'
            b"<map>\n"
            b'  <boolean name="checkin_enable_service" value="true" />\n'
            b'  <boolean name="gcm_enable_mcs_service" value="true" />\n'
            b"</map>\n"
        ),
    }
    files: dict[str, bytes] = {
        str(spec.component(component_id)["runtimePath"]).lstrip("/"): component_payloads[component_id]
        for component_id in ("gmsCore", "gsfProxy", "playStoreSeed")
    }
    files.update(dynamic_policies)
    directories: set[str] = set()
    for relative in files:
        parts = relative.split("/")[:-1]
        directories.update("/".join(parts[:length]) for length in range(1, len(parts) + 1))

    with tempfile.TemporaryDirectory(prefix="xenoid-google-multiapi-context-") as raw:
        context = Path(raw)
        payload_root = context / "payload" / "google-services"
        for relative, payload in files.items():
            target = payload_root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
        props = context / "payload" / "props" / "system_build.prop"
        props.parent.mkdir(parents=True)
        props.write_text("ro.product.xenoid.google_provider=microg\n", encoding="utf-8")
        dockerfile = context / "Dockerfile"
        label_lines = [f'LABEL {key}="{value}"' for key, value in sorted(spec.labels.items())]
        dockerfile.write_text(
            "\n".join(label_lines)
            + "\nCOPY --chown=0:0 payload/google-services/ /\n"
            + "COPY payload/xenoid-daemon.apk /data/local/tmp/xenoid-daemon.apk\n",
            encoding="utf-8",
        )
        set_tree_metadata(context)
        write_context_manifest(context)

        # Stage manifest carries API-33 policy hashes (deliberately different from dynamic XML bytes).
        stage_files = {
            str(spec.component(cid)["runtimePath"]).lstrip("/"): {
                "sha256": hashlib.sha256(component_payloads[cid]).hexdigest(),
                "size": len(component_payloads[cid]),
                "mode": 0o644,
                "mtimeUtc": 0,
            }
            for cid in ("gmsCore", "gsfProxy", "playStoreSeed")
        }
        for record in spec.product_policy["outputs"]:
            stage_files[str(record["path"]).lstrip("/")] = {
                "sha256": str(record["sha256"]),
                "size": None,
                "mode": 0o644,
                "policy": True,
            }
        stage = gs.StageHandle(
            root=context,
            tree=payload_root,
            token="0" * 32,
            file_manifest=stage_files,
            directory_manifest={relative: {"mode": 0o755, "mtimeUtc": 0} for relative in directories},
            metadata_digest="1" * 64,
        )

        # API 33 rejects non-pinned policy hashes; API 35 and 36 validate dynamic XML + pinned APKs.
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage, api_level=33)
        for api_level in (35, 36):
            result = gs.verify_context_copy(context, spec, stage, api_level=api_level)
            assert result["ok"] is True and result["files"] == 7

        # FAKE_PACKAGE_SIGNATURE in privapp XML must fail closed on API >= 34.
        privapp_path = payload_root / "system/product/etc/permissions/privapp-permissions-xenoid-microg.xml"
        orig_privapp = privapp_path.read_bytes()
        privapp_path.write_bytes(
            orig_privapp.replace(
                b"PROVIDE_REMOTE_CREDENTIALS",
                b"FAKE_PACKAGE_SIGNATURE",
            )
        )
        set_tree_metadata(context)
        write_context_manifest(context)
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage, api_level=35)

        # Missing com.google.android.gms in privapp XML must fail closed.
        privapp_path.write_bytes(b'<?xml version="1.0" encoding="utf-8"?>\n<permissions />\n')
        set_tree_metadata(context)
        write_context_manifest(context)
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage, api_level=35)
        privapp_path.write_bytes(orig_privapp)

        # Tampered APK payload must still fail exact SHA-256 verification on API >= 34.
        gms_path = payload_root / "system/product/priv-app/GmsCore/GmsCore.apk"
        gms_path.write_bytes(component_payloads["gmsCore"][:-1] + b"X")
        set_tree_metadata(context)
        write_context_manifest(context)
        expect_error("google_services_asset_invalid", gs.verify_context_copy, context, spec, stage, api_level=35)

    # Verify resolve_google_runtime_spec runtime_api gate (33, 35, 36 allowed; 32, 34, 37, bool rejected)
    cfg_microg = new_instance_config("test", INSTANCE_ID)
    for ok_api in (33, 35, 36):
        resolved = gs.resolve_google_runtime_spec(
            SimpleNamespace(project_root=ROOT), cfg_microg, "contract", require_assets=False, runtime_api=ok_api
        )
        assert resolved is not None and resolved.release == gs.MICROG_PLAY_RELEASE
    for bad_api in (32, 34, 37, True, False):
        expect_error(
            "google_services_spec_mismatch",
            gs.resolve_google_runtime_spec,
            SimpleNamespace(project_root=ROOT),
            cfg_microg,
            "contract",
            require_assets=False,
            runtime_api=bad_api,  # type: ignore[arg-type]
        )


def test_container_effective_image_identity_uses_preobserved_desired() -> None:
    """Version-bump / daemon-only upgrades reuse a boot-compatible image without
    building a new image record for the bumped inputSha256; passing desired_runtime
    must resolve exact identity instead of failing with runtime_image_required."""
    from xenoid.backend import RuntimeManager

    manager = object.__new__(RuntimeManager)

    def _fail_selected():
        raise InstanceError("runtime_image_required", "no image for bumped input")

    manager.selected_runtime_image = _fail_selected  # type: ignore[method-assign]
    desired = {
        "imageId": "sha256:" + "a" * 64,
        "inputSha256": "1" * 64,
        "bootInputSha256": "2" * 64,
    }
    container = {"Image": desired["imageId"]}
    identity = manager._container_effective_image_identity(
        container,
        desired_runtime=desired,
    )
    assert identity["ok"] is True, identity
    assert identity["match"] == "exact", identity
    assert identity["containerInputSha256"] == desired["inputSha256"], identity
    assert identity["containerBootInputSha256"] == desired["bootInputSha256"], identity


def main() -> int:
    test_registry_and_metadata()
    test_container_effective_image_identity_uses_preobserved_desired()
    test_multi_api_and_non_raven_microg_support()
    test_config_pairs_and_retired_resolution()
    test_initialize_defaults_and_explicit_disable()
    test_archive_path_rules()
    test_certificate_rules()
    test_safe_source_copy()
    test_pinned_asset_download()
    test_automatic_asset_acquisition_flow()
    test_v2_quick_asset_validation()
    test_import_microg_filename_validation()
    test_binding_transitions()
    test_runtime_google_identity_rotation_contract()
    test_offline_identity_downgrades_cloud_messaging()
    test_regeneration_snapshot_uses_passive_inspect_only()
    test_apk_signer_history_uses_bounded_runner()
    test_updated_system_component_uses_public_flag()
    test_apksigner_chronological_lineage_and_api33_selection()
    test_play_store_rollback_is_verified_and_scoped()
    test_google_convergence_rolls_back_only_failed_store_updates()
    test_online_identity_commitment_and_cli_modes()
    test_google_signature_policy_uses_live_image()
    test_google_identity_response_contract()
    test_canonical_v2_runtime_context_copy()
    print("google services synthetic tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
