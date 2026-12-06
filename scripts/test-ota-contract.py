#!/usr/bin/env python3
"""Runtime-free contract suite for signed OTA manifests, bundles, and rollback plans."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable
from types import SimpleNamespace
from unittest import mock
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from xenoid import ota  # noqa: E402
from xenoid.backend import RuntimeManager
from xenoid.operation_lock import operation_lock_is_held

Case = Callable[[], None]
CASES: dict[str, Case] = {}

# RFC 8032 Section 7.1 official Ed25519 test vectors (public test data).
_RFC8032_VECTORS = (
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
)

_TEST_SEED = bytes.fromhex(_RFC8032_VECTORS[0][0])
_TEST_PUB = bytes.fromhex(_RFC8032_VECTORS[0][1])
_TEST_SEED_B64 = base64.b64encode(_TEST_SEED).decode("ascii")
_TEST_PUB_B64 = base64.b64encode(_TEST_PUB).decode("ascii")
_ALT_SEED = bytes.fromhex(_RFC8032_VECTORS[1][0])
_ALT_PUB_B64 = base64.b64encode(bytes.fromhex(_RFC8032_VECTORS[1][1])).decode("ascii")


class ContractFailure(AssertionError):
    pass


def contract_case(name: str) -> Callable[[Case], Case]:
    def register(fn: Case) -> Case:
        if name in CASES:
            raise RuntimeError(f"duplicate case: {name}")
        CASES[name] = fn
        return fn
    return register


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractFailure(message)


def expect_ota_error(code: str, fn: Callable[[], Any], message: str) -> None:
    try:
        fn()
    except ota.OtaVerificationError as exc:
        require(exc.code == code, f"{message}: expected {code}, got {exc.code} ({exc.message})")
        return
    raise ContractFailure(f"{message}: expected OtaVerificationError({code}), but succeeded")


def _stage_synthetic_artifacts(artifact_root: Path) -> None:
    elf_header = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\xb7\x00"
    payloads = {
        "daemon/app/build/outputs/apk/debug/app-debug.apk": (b"PK\x03\x04synthetic-daemon-apk", 0o644),
        "native/xenoid-rootd/xenoid-rootd-arm64": (elf_header + b"synthetic-rootd-arm64", 0o755),
        "native/xenoid-shim/libxenoid_shim-arm64.so": (elf_header + b"synthetic-shim-arm64", 0o644),
        "native/xenoid-input/xenoid-input": (elf_header + b"synthetic-input-helper", 0o755),
        "native/xenoid-hide/xenoid-hide": (elf_header + b"synthetic-hide-helper", 0o755),
        "native/xenoid-profile/xenoid-profile": (elf_header + b"synthetic-profile-helper", 0o755),
        "native/xenoid-netctl/xenoid-netctl": (elf_header + b"synthetic-netctl-helper", 0o755),
    }
    for rel, (content, mode) in payloads.items():
        target = artifact_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        target.chmod(mode)


def _run_make_bundle(
    artifact_root: Path,
    output_root: Path,
    version: str = "0.9.4",
    *,
    extra_args: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env.pop(ota.OTA_PUBKEY_ENV, None)
    env.pop(ota.OTA_SIGNING_KEY_ENV, None)
    env.pop(ota.OTA_SIGNING_KEY_FILE_ENV, None)
    env["XENOID_ARTIFACT_ROOT"] = str(artifact_root)
    env["XENOID_OTA_OUTPUT_ROOT"] = str(output_root)
    env["SOURCE_DATE_EPOCH"] = "1700000000"
    if extra_env:
        env.update(extra_env)
    cmd = [str(ROOT / "scripts" / "make-ota-bundle.sh"), version]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, env=env, text=True, capture_output=True, cwd=ROOT)


def _repack_bundle(
    source_bundle: Path,
    dest_bundle: Path,
    transform: Callable[[tarfile.TarFile, list[tuple[tarfile.TarInfo, bytes]]], None],
) -> None:
    entries: list[tuple[tarfile.TarInfo, bytes]] = []
    with tarfile.open(source_bundle, "r:gz") as src:
        for member in src.getmembers():
            data = b""
            if member.isfile():
                stream = src.extractfile(member)
                assert stream is not None
                data = stream.read()
            copied = tarfile.TarInfo(member.name)
            copied.type = member.type
            copied.mode = member.mode
            copied.size = len(data)
            copied.mtime = member.mtime
            copied.uid = 0
            copied.gid = 0
            copied.uname = ""
            copied.gname = ""
            entries.append((copied, data))
    with tarfile.open(dest_bundle, "w:gz") as dst:
        transform(dst, entries)


@contract_case("rfc8032Ed25519VectorsAndOpenSslInterop")
def rfc8032_ed25519_vectors_and_openssl_interop() -> None:
    for idx, (seed_hex, pub_hex, msg_hex, sig_hex) in enumerate(_RFC8032_VECTORS):
        seed = bytes.fromhex(seed_hex)
        expected_pub = bytes.fromhex(pub_hex)
        msg = bytes.fromhex(msg_hex)
        expected_sig = bytes.fromhex(sig_hex)

        derived_pub = ota.ed25519_public_key_from_seed(seed)
        require(derived_pub == expected_pub, f"vector {idx}: derived pubkey mismatch")
        sig = ota.ed25519_sign(seed, msg)
        require(sig == expected_sig, f"vector {idx}: signature mismatch")
        require(ota.ed25519_verify(expected_pub, msg, sig), f"vector {idx}: valid sig rejected")

        # Tampered signature and message must fail.
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0x01
        require(not ota.ed25519_verify(expected_pub, msg, bytes(bad_sig)), f"vector {idx}: tampered sig accepted")
        require(not ota.ed25519_verify(expected_pub, msg + b"\x00", sig), f"vector {idx}: tampered msg accepted")

    # Non-canonical scalar S >= L must be rejected.
    s_overflow = int.from_bytes(bytes.fromhex(_RFC8032_VECTORS[0][3])[32:], "little") + ota._ED_L
    malleated_sig = bytes.fromhex(_RFC8032_VECTORS[0][3])[:32] + s_overflow.to_bytes(32, "little")
    require(not ota.ed25519_verify(_TEST_PUB, b"", malleated_sig), "malleated S >= L signature accepted")

    # Small-order identity public key (y=1, x=0) must be rejected.
    identity_pub = bytes([1] + [0] * 31)
    identity_sig = identity_pub + bytes(32)
    require(not ota.ed25519_verify(identity_pub, b"msg", identity_sig), "identity pubkey accepted")
    expect_ota_error(
        "ota_pubkey_invalid",
        lambda: ota.parse_ed25519_public_key(base64.b64encode(identity_pub).decode("ascii")),
        "identity pubkey parsing",
    )

    # SPKI DER, PEM, PKCS#8 DER, and 64-byte keypair formats must parse cleanly.
    spki_der = ota._ED25519_SPKI_PREFIX + _TEST_PUB
    require(ota.parse_ed25519_public_key(base64.b64encode(spki_der).decode("ascii")) == _TEST_PUB, "SPKI DER pubkey")
    pem_pub = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki_der).decode("ascii") + "\n-----END PUBLIC KEY-----\n"
    require(ota.parse_ed25519_public_key(pem_pub) == _TEST_PUB, "SPKI PEM pubkey")
    pkcs8_der = ota._ED25519_PKCS8_PREFIX + _TEST_SEED
    require(ota.parse_ed25519_signing_key(base64.b64encode(pkcs8_der).decode("ascii")) == _TEST_SEED, "PKCS#8 DER seed")
    require(ota.parse_ed25519_signing_key(base64.b64encode(_TEST_SEED + _TEST_PUB).decode("ascii")) == _TEST_SEED, "64B keypair")

    # Cross-check with host OpenSSL if Ed25519 pkeyutl -rawin is supported.
    openssl = shutil.which("openssl")
    if openssl:
        with tempfile.TemporaryDirectory(prefix="xenoid-ota-openssl-") as tmp:
            tmp_path = Path(tmp)
            pub_file = tmp_path / "pub.pem"
            msg_file = tmp_path / "msg.bin"
            sig_file = tmp_path / "sig.bin"
            pub_file.write_text(pem_pub, encoding="utf-8")
            msg_data = b"xenoid-ota-cross-check"
            msg_file.write_bytes(msg_data)
            sig_file.write_bytes(ota.ed25519_sign(_TEST_SEED, msg_data))
            proc = subprocess.run(
                [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_file), "-rawin", "-in", str(msg_file), "-sigfile", str(sig_file)],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0 and "unknown option" not in proc.stderr.lower():
                raise ContractFailure(f"OpenSSL rejected pure-Python Ed25519 signature: {proc.stderr}")


@contract_case("bundleCreationDeterminismAndVerification")
def bundle_creation_determinism_and_verification() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-make-") as tmp:
        root = Path(tmp)
        artifacts = root / "artifacts"
        out1 = root / "out1"
        out2 = root / "out2"
        out_signed = root / "out-signed"
        _stage_synthetic_artifacts(artifacts)

        p1 = _run_make_bundle(artifacts, out1, "0.9.4", extra_args=["--channel", "beta", "--min-runtime-schema", "1"])
        require(p1.returncode == 0, f"make-ota-bundle failed: {p1.stderr}")
        bundle1 = Path(p1.stdout.strip())
        require(bundle1.is_file(), "bundle1 not created")

        p2 = _run_make_bundle(artifacts, out2, "0.9.4", extra_args=["--channel", "beta", "--min-runtime-schema", "1"])
        require(p2.returncode == 0, f"second make-ota-bundle failed: {p2.stderr}")
        bundle2 = Path(p2.stdout.strip())
        require(bundle1.read_bytes() == bundle2.read_bytes(), "bundles not deterministic under SOURCE_DATE_EPOCH")

        report = ota.verify_ota_bundle(bundle1, pubkey_b64="", require_all_targets=True, check_sensitive=True)
        require(report["ok"] is True, "unsigned bundle verification failed")
        require(report["schema"] == ota.OTA_MANIFEST_SCHEMA, "wrong schema")
        require(report["version"] == "0.9.4", "wrong version")
        require(report["channel"] == "beta", "wrong channel")
        require(report["signaturePresent"] is False and report["signatureVerified"] is False, "unexpected sig flags")
        require(report["manifest"]["apply"] == list(ota.OTA_TARGET_ORDER), "apply order mismatch")
        require("remotePath" not in report["manifest"]["targets"]["daemon"], "daemon should omit remotePath")
        for non_daemon in ("rootd", "shimArm64", "input", "hide", "profile", "netctl"):
            require(
                report["manifest"]["targets"][non_daemon]["remotePath"] == ota.OTA_TARGET_SPECS[non_daemon].remote_path,
                f"remotePath mismatch for {non_daemon}",
            )

        # Signed build via XENOID_OTA_SIGNING_KEY.
        ps = _run_make_bundle(
            artifacts,
            out_signed,
            "0.9.5",
            extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64},
        )
        require(ps.returncode == 0, f"signed make-ota-bundle failed: {ps.stderr}")
        signed_bundle = Path(ps.stdout.strip())
        s_report = ota.verify_ota_bundle(
            signed_bundle,
            pubkey_b64=_TEST_PUB_B64,
            require_signature=True,
            require_all_targets=True,
        )
        require(s_report["signaturePresent"] is True and s_report["signatureVerified"] is True, "signed verify failed")

        # Extraction produces verified files on disk.
        extracted = ota.extract_verified_bundle(
            signed_bundle,
            root / "extracted",
            pubkey_b64=_TEST_PUB_B64,
            require_signature=True,
            require_all_targets=True,
        )
        require(set(extracted["extractedTargets"].keys()) == set(ota.OTA_TARGET_ORDER), "extracted targets incomplete")
        for target_name, extracted_path in extracted["extractedTargets"].items():
            data = Path(extracted_path).read_bytes()
            require(
                hashlib.sha256(data).hexdigest() == extracted["manifest"]["targets"][target_name]["sha256"],
                f"extracted digest mismatch for {target_name}",
            )

        # Invalid version and missing artifact rejection in script.
        bad_ver = _run_make_bundle(artifacts, root / "badver", "a/../../outside")
        require(bad_ver.returncode == 64 and bad_ver.stderr.strip() == "release_version_invalid", "bad version script check")

        (artifacts / "native/xenoid-rootd/xenoid-rootd-arm64").unlink()
        missing = _run_make_bundle(artifacts, root / "missing", "0.9.6")
        require(missing.returncode == 1 and missing.stderr.strip() == "artifact_snapshot_invalid", "missing rootd check")


@contract_case("tamperedPayloadAndManifestRejected")
def tampered_payload_and_manifest_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-tamper-") as tmp:
        root = Path(tmp)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)
        p = _run_make_bundle(artifacts, root / "out", "0.9.4", extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64})
        require(p.returncode == 0, "base bundle build failed")
        base_bundle = Path(p.stdout.strip())

        # 1. Flip 1 byte of same length in payload -> digest mismatch.
        tampered_digest = root / "tampered-digest.tar.gz"

        def _flip_byte(dst: tarfile.TarFile, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
            for info, data in entries:
                if info.name.endswith("/payload/xenoid-input"):
                    mut = bytearray(data)
                    mut[-1] ^= 0xFF
                    data = bytes(mut)
                    info.size = len(data)
                dst.addfile(info, io.BytesIO(data) if info.isfile() else None)

        _repack_bundle(base_bundle, tampered_digest, _flip_byte)
        expect_ota_error(
            "ota_payload_digest_mismatch",
            lambda: ota.verify_ota_bundle(tampered_digest, pubkey_b64=_TEST_PUB_B64, require_signature=True),
            "tampered payload digest",
        )

        # 2. Append 1 byte to payload -> size mismatch.
        tampered_size = root / "tampered-size.tar.gz"

        def _grow_payload(dst: tarfile.TarFile, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
            for info, data in entries:
                if info.name.endswith("/payload/xenoid-daemon.apk"):
                    data = data + b"X"
                    info.size = len(data)
                dst.addfile(info, io.BytesIO(data) if info.isfile() else None)

        _repack_bundle(base_bundle, tampered_size, _grow_payload)
        expect_ota_error(
            "ota_payload_size_mismatch",
            lambda: ota.verify_ota_bundle(tampered_size, pubkey_b64=_TEST_PUB_B64, require_signature=True),
            "tampered payload size",
        )

        # 3. Smuggled extra file -> archive unsafe.
        extra_file = root / "extra-file.tar.gz"

        def _add_extra(dst: tarfile.TarFile, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
            for info, data in entries:
                dst.addfile(info, io.BytesIO(data) if info.isfile() else None)
            extra = tarfile.TarInfo("xenoid-0.9.4/payload/evil")
            extra.mode = 0o644
            extra.size = 4
            dst.addfile(extra, io.BytesIO(b"evil"))

        _repack_bundle(base_bundle, extra_file, _add_extra)
        expect_ota_error(
            "ota_archive_unsafe",
            lambda: ota.verify_ota_bundle(extra_file, pubkey_b64=""),
            "smuggled extra file",
        )

        # 4. Wrong executable mode in tar -> archive unsafe.
        bad_mode = root / "bad-mode.tar.gz"

        def _clear_exec(dst: tarfile.TarFile, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
            for info, data in entries:
                if info.name.endswith("/payload/xenoid-rootd-arm64"):
                    info.mode = 0o644
                dst.addfile(info, io.BytesIO(data) if info.isfile() else None)

        _repack_bundle(base_bundle, bad_mode, _clear_exec)
        expect_ota_error(
            "ota_archive_unsafe",
            lambda: ota.verify_ota_bundle(bad_mode, pubkey_b64=""),
            "tar executable bit mismatch",
        )

        # 5. Unauthorized remotePath in manifest -> manifest invalid.
        bad_remote = root / "bad-remote.tar.gz"

        def _rewrite_remote(dst: tarfile.TarFile, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
            for info, data in entries:
                if info.name.endswith("/manifest.json"):
                    m = json.loads(data.decode("utf-8"))
                    m.pop("ed25519Signature", None)
                    m["targets"]["input"]["remotePath"] = "/system/bin/sh"
                    data = (json.dumps(m, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    info.size = len(data)
                dst.addfile(info, io.BytesIO(data) if info.isfile() else None)

        _repack_bundle(base_bundle, bad_remote, _rewrite_remote)
        expect_ota_error(
            "ota_manifest_invalid",
            lambda: ota.verify_ota_bundle(bad_remote, pubkey_b64=""),
            "unauthorized remotePath",
        )


@contract_case("unsafeTarArchivesRejected")
def unsafe_tar_archives_rejected() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-tar-") as tmp:
        root = Path(tmp)

        def _build_raw(name: str, setup: Callable[[tarfile.TarFile], None]) -> Path:
            dest = root / name
            with tarfile.open(dest, "w:gz") as tf:
                setup(tf)
            return dest

        # Path traversal.
        traversal = _build_raw("traversal.tar.gz", lambda tf: (
            tf.addfile(tarfile.TarInfo("xenoid-1.0.0/../escape.txt"), io.BytesIO(b"x"))
        ))
        expect_ota_error("ota_archive_unsafe", lambda: ota.verify_ota_bundle(traversal, pubkey_b64=""), "path traversal")

        # Absolute path.
        absolute = _build_raw("absolute.tar.gz", lambda tf: (
            tf.addfile(tarfile.TarInfo("/etc/passwd"), io.BytesIO(b"x"))
        ))
        expect_ota_error("ota_archive_unsafe", lambda: ota.verify_ota_bundle(absolute, pubkey_b64=""), "absolute path")

        # Symlink member.
        def _add_symlink(tf: tarfile.TarFile) -> None:
            sym = tarfile.TarInfo("xenoid-1.0.0/payload/link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            tf.addfile(sym)

        symlink_tar = _build_raw("symlink.tar.gz", _add_symlink)
        expect_ota_error("ota_archive_unsafe", lambda: ota.verify_ota_bundle(symlink_tar, pubkey_b64=""), "symlink tar")

        # Hardlink member.
        def _add_hardlink(tf: tarfile.TarFile) -> None:
            lnk = tarfile.TarInfo("xenoid-1.0.0/payload/hard")
            lnk.type = tarfile.LNKTYPE
            lnk.linkname = "xenoid-1.0.0/manifest.json"
            tf.addfile(lnk)

        hardlink_tar = _build_raw("hardlink.tar.gz", _add_hardlink)
        expect_ota_error("ota_archive_unsafe", lambda: ota.verify_ota_bundle(hardlink_tar, pubkey_b64=""), "hardlink tar")

        # FIFO device member.
        def _add_fifo(tf: tarfile.TarFile) -> None:
            fifo = tarfile.TarInfo("xenoid-1.0.0/payload/pipe")
            fifo.type = tarfile.FIFOTYPE
            tf.addfile(fifo)

        fifo_tar = _build_raw("fifo.tar.gz", _add_fifo)
        expect_ota_error("ota_archive_unsafe", lambda: ota.verify_ota_bundle(fifo_tar, pubkey_b64=""), "fifo tar")

        # Duplicate member.
        def _add_dup(tf: tarfile.TarFile) -> None:
            for _ in range(2):
                entry = tarfile.TarInfo("xenoid-1.0.0/manifest.json")
                entry.size = 2
                tf.addfile(entry, io.BytesIO(b"{}"))

        dup_tar = _build_raw("dup.tar.gz", _add_dup)
        expect_ota_error("ota_archive_unsafe", lambda: ota.verify_ota_bundle(dup_tar, pubkey_b64=""), "duplicate tar entry")

        # Symlink pointing to bundle file itself.
        bundle_link = root / "link-bundle.tar.gz"
        bundle_link.symlink_to(traversal)
        expect_ota_error("ota_bundle_invalid", lambda: ota.verify_ota_bundle(bundle_link, pubkey_b64=""), "symlink bundle path")


@contract_case("ed25519SignatureEnforcement")
def ed25519_signature_enforcement() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-sig-") as tmp:
        root = Path(tmp)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)

        p_unsigned = _run_make_bundle(artifacts, root / "unsigned", "0.9.4")
        require(p_unsigned.returncode == 0, "unsigned bundle build failed")
        unsigned_bundle = Path(p_unsigned.stdout.strip())

        p_signed = _run_make_bundle(
            artifacts,
            root / "signed",
            "0.9.4",
            extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64},
        )
        require(p_signed.returncode == 0, "signed bundle build failed")
        signed_bundle = Path(p_signed.stdout.strip())

        # Missing signature rejected when pubkey_b64, XENOID_OTA_PUBKEY, or require_signature is set.
        expect_ota_error(
            "ota_signature_required",
            lambda: ota.verify_ota_bundle(unsigned_bundle, pubkey_b64=_TEST_PUB_B64),
            "unsigned with explicit pubkey",
        )
        expect_ota_error(
            "ota_signature_required",
            lambda: ota.verify_ota_bundle(unsigned_bundle, pubkey_b64="", require_signature=True),
            "unsigned with require_signature",
        )
        prev_env = os.environ.get(ota.OTA_PUBKEY_ENV)
        try:
            os.environ[ota.OTA_PUBKEY_ENV] = _TEST_PUB_B64
            expect_ota_error(
                "ota_signature_required",
                lambda: ota.verify_ota_bundle(unsigned_bundle),
                "unsigned with env pubkey",
            )
            env_ok = ota.verify_ota_bundle(signed_bundle)
            require(env_ok["signatureVerified"] is True, "env pubkey failed to verify valid signed bundle")
        finally:
            if prev_env is None:
                os.environ.pop(ota.OTA_PUBKEY_ENV, None)
            else:
                os.environ[ota.OTA_PUBKEY_ENV] = prev_env

        # Wrong public key rejects valid signature.
        expect_ota_error(
            "ota_signature_invalid",
            lambda: ota.verify_ota_bundle(signed_bundle, pubkey_b64=_ALT_PUB_B64),
            "wrong public key",
        )

        # Signed bundle with require_signature=True but no pubkey fails closed.
        expect_ota_error(
            "ota_pubkey_invalid",
            lambda: ota.verify_ota_bundle(signed_bundle, pubkey_b64="", require_signature=True),
            "require_signature without pubkey",
        )

        # Tampered manifest channel invalidates signature.
        tampered_manifest = root / "tampered-manifest.tar.gz"

        def _mut_channel(dst: tarfile.TarFile, entries: list[tuple[tarfile.TarInfo, bytes]]) -> None:
            for info, data in entries:
                if info.name.endswith("/manifest.json"):
                    m = json.loads(data.decode("utf-8"))
                    m["channel"] = "canary"
                    data = (json.dumps(m, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                    info.size = len(data)
                dst.addfile(info, io.BytesIO(data) if info.isfile() else None)

        _repack_bundle(signed_bundle, tampered_manifest, _mut_channel)
        expect_ota_error(
            "ota_signature_invalid",
            lambda: ota.verify_ota_bundle(tampered_manifest, pubkey_b64=_TEST_PUB_B64),
            "tampered manifest channel",
        )


@contract_case("minRuntimeSchemaEnforcement")
def min_runtime_schema_enforcement() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-schema-") as tmp:
        root = Path(tmp)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)
        p = _run_make_bundle(artifacts, root / "out", "1.0.0", extra_args=["--min-runtime-schema", "2"])
        require(p.returncode == 0, f"schema=2 bundle failed: {p.stderr}")
        bundle = Path(p.stdout.strip())

        expect_ota_error(
            "ota_runtime_schema_incompatible",
            lambda: ota.verify_ota_bundle(bundle, pubkey_b64="", current_runtime_schema=1),
            "minRuntimeSchema=2 on host schema=1",
        )
        ok_same = ota.verify_ota_bundle(bundle, pubkey_b64="", current_runtime_schema=2)
        require(ok_same["minRuntimeSchema"] == 2, "minRuntimeSchema=2 should pass on host schema=2")
        ok_newer = ota.verify_ota_bundle(bundle, pubkey_b64="", current_runtime_schema=3)
        require(ok_newer["ok"] is True, "minRuntimeSchema=2 should pass on host schema=3")


@contract_case("versionComparisonSemantics")
def version_comparison_semantics() -> None:
    require(ota.compare_versions("0.9.3", "0.9.4") == -1, "0.9.3 < 0.9.4")
    require(ota.compare_versions("0.9.3", "0.10.0") == -1, "0.9.3 < 0.10.0")
    require(ota.compare_versions("0.9.3", "0.9.3") == 0, "0.9.3 == 0.9.3")
    require(ota.compare_versions("1.0", "1.0.0") == 0, "1.0 == 1.0.0")
    require(ota.compare_versions("1.0.0-rc.1", "1.0.0") == -1, "1.0.0-rc.1 < 1.0.0")
    require(ota.compare_versions("1.0.0", "1.0.0-rc.1") == 1, "1.0.0 > 1.0.0-rc.1")
    require(ota.compare_versions("1.0.0-alpha.2", "1.0.0-alpha.10") == -1, "1.0.0-alpha.2 < 1.0.0-alpha.10")
    require(ota.compare_versions("1.0.0-beta.1", "1.0.0-rc.1") == -1, "beta < rc")
    require(ota.is_update_available("0.9.3", "0.9.4") is True, "upgrade available")
    require(ota.is_update_available("0.9.4", "0.9.3") is False, "downgrade not update")
    require(ota.is_update_available("0.9.3", "0.9.3") is False, "same version not update")


@contract_case("transactionalRollbackPlanGeneration")
def transactional_rollback_plan_generation() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-plan-") as tmp:
        root = Path(tmp)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)
        p = _run_make_bundle(artifacts, root / "out", "0.9.4", extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64})
        require(p.returncode == 0, "bundle build for plan failed")
        extracted = ota.extract_verified_bundle(
            Path(p.stdout.strip()),
            root / "extracted",
            pubkey_b64=_TEST_PUB_B64,
            require_signature=True,
        )
        plan = ota.build_ota_apply_plan(
            extracted,
            txn_id="0123456789abcdef01234567",
            current_version="0.9.3",
        )
        require(plan["schema"] == ota.OTA_APPLY_PLAN_SCHEMA, "plan schema mismatch")
        require(plan["stagingDir"] == "/data/local/tmp/.ota-0123456789abcdef01234567", "stagingDir mismatch")
        require(plan["backupDir"] == "/data/local/tmp/.ota-0123456789abcdef01234567/backup", "backupDir mismatch")
        require(plan["versionRelation"] == "upgrade", "versionRelation mismatch")
        require(plan["requireLiveAcceptance"] is True, "LiveAcceptance must be required")
        apply_targets = [step["target"] for step in plan["applySteps"]]
        rollback_targets = [step["target"] for step in plan["rollbackSteps"]]
        require(apply_targets == list(ota.OTA_TARGET_ORDER), "applySteps order mismatch")
        require(rollback_targets == list(reversed(ota.OTA_TARGET_ORDER)), "rollbackSteps must be reverse order")
        for step in plan["applySteps"]:
            require(step["stagedRemotePath"].startswith(plan["stagingDir"] + "/"), "stagedRemotePath outside stagingDir")
            require(step["backupRemotePath"].startswith(plan["backupDir"] + "/"), "backupRemotePath outside backupDir")
            require(Path(step["localPath"]).is_file(), f"localPath missing for {step['target']}")
        expect_ota_error(
            "ota_manifest_invalid",
            lambda: ota.build_ota_apply_plan(extracted, txn_id="../escape"),
            "invalid txn_id rejected",
        )


class _OtaRuntime(RuntimeManager):
    """Filesystem-backed guest adapter; real OTA transaction and bootstrap logic run unchanged."""

    def __init__(self, root: Path, artifacts: Path, fail_replace: bool = False) -> None:
        self.context = SimpleNamespace(
            state_root=root / "instances" / "test-instance", project_root=ROOT,
            instance_id="test-instance",
        )
        self.artifacts = artifacts
        self.guest = root / "guest"
        self.container_id = "a" * 64
        self.schema = "1"
        self.fail_replace = fail_replace
        self.commands: list[str] = []
        self.rootd_running = True
        self.rootd_starts: list[str] = []
        self.inspection_active = True
        self.inspection_restart = False
        self.restarted = False
        self.installed_apk = "/data/app/daemon/base.apk"
        self.guest_path("/data/local/tmp").mkdir(parents=True)
        self.guest_path(self.installed_apk).parent.mkdir(parents=True)
        self.guest_path(self.installed_apk).write_bytes(b"old-daemon-apk")
        for spec in ota.OTA_TARGET_SPECS.values():
            if spec.remote_path:
                path = self.guest_path(spec.remote_path)
                path.write_bytes((artifacts / spec.artifact_path).read_bytes() + b"-old")
                path.chmod(spec.mode)
        self.old_files = {spec.remote_path: self.guest_path(spec.remote_path).read_bytes()
                          for spec in ota.OTA_TARGET_SPECS.values() if spec.remote_path}
        state = self.guest_path("/data/local/tmp/xenoid-ota/state.json")
        state.parent.mkdir()
        state.write_bytes(b'{"schema":"dev.xenoid.ota-state/v1","version":"0.9.3"}\n')
        self.old_state = state.read_bytes()

    def guest_path(self, remote: str) -> Path:
        return self.guest / remote.lstrip("/")

    def _owned_container_record(self, **kwargs: Any) -> tuple[dict[str, Any], None]:
        return {"Id": self.container_id, "State": {"Running": True},
                "Config": {"Labels": {"dev.xenoid.runtime_schema": self.schema}}}, None

    def docker_env(self) -> dict[str, str]:
        return dict(os.environ)

    def _artifact_consumer_root(self, consumer: Any) -> Path:
        require(tuple(consumer) == ota.OTA_TARGET_ORDER, "make omitted a live-deployable target")
        return self.artifacts

    def docker_exec(self, args: list[str], **kwargs: Any) -> dict[str, Any]:
        require(operation_lock_is_held(self.context.instance_id), "guest mutation outside instance lock")
        command = args[2]
        self.commands.append(command)
        local_command = command.replace("/data/", str(self.guest / "data") + "/")
        local_command = local_command.replace("chown 0:0", "true").replace("sync", "true")
        executed = subprocess.run(["bash", "-c", local_command], text=True, capture_output=True)
        if self.fail_replace and "mv -f" in command and command.endswith("/data/local/tmp/xenoid-netctl; sync"):
            self.fail_replace = False
            return {"ok": False}
        return {"ok": executed.returncode == 0, "stdout": executed.stdout, "stderr": executed.stderr}

    def _ota_copy(self, source: str, destination: str) -> None:
        require(operation_lock_is_held(self.context.instance_id), "copy outside instance lock")
        source_path = self.guest_path(source.split(":", 1)[1]) if source.startswith(self.container_id + ":") else Path(source)
        dest_path = self.guest_path(destination.split(":", 1)[1]) if destination.startswith(self.container_id + ":") else Path(destination)
        shutil.copyfile(source_path, dest_path)

    def _remote_file_identity(self, remote_path: str, *, require_arm64_elf: bool) -> dict[str, Any]:
        return self._local_deploy_identity(self.guest_path(remote_path), require_arm64_elf=require_arm64_elf)

    def adb(self, args: list[str], **kwargs: Any) -> dict[str, Any]:
        require(operation_lock_is_held(self.context.instance_id), "ADB mutation outside instance lock")
        if args[:3] == ["shell", "pm", "path"]:
            return {"ok": True, "stdout": "package:" + self.installed_apk + "\n"}
        if args[:3] == ["install", "-r", "-d"]:
            shutil.copyfile(args[3], self.guest_path(self.installed_apk))
        return {"ok": True}

    def install_daemon(self, apk_path: str) -> dict[str, Any]:
        require(operation_lock_is_held(self.context.instance_id), "APK update outside instance lock")
        shutil.copyfile(apk_path, self.guest_path(self.installed_apk))
        return {"ok": True}

    def _installed_daemon_apk_identity(self) -> dict[str, Any]:
        return self._remote_file_identity(self.installed_apk, require_arm64_elf=False)

    def _rootd_owned_process(self, **kwargs: Any) -> tuple[Any, str]:
        if self.rootd_running:
            identity = self._remote_file_identity("/data/local/tmp/xenoid-rootd", require_arm64_elf=True)
            return {"pid": 100, "startTime": 1, "digest": identity["sha256"]}, "valid"
        return None, "absent"

    def _terminate_rootd_process(self, identity: Any, **kwargs: Any) -> bool:
        self.rootd_running = False
        return True

    def _rootd_remote_digest(self, path: str, **kwargs: Any) -> str:
        return self._remote_file_identity(path, require_arm64_elf=True)["sha256"]

    def _rootd_authentication(self, client: Any, **kwargs: Any) -> str:
        return "ok" if self.rootd_running else "rootd_unavailable"

    def _launch_rootd_with_token(self, container_id: str, token: str, timeout: float) -> bool:
        self.rootd_starts.append(self._rootd_remote_digest("/data/local/tmp/xenoid-rootd"))
        self.rootd_running = True
        return True

    def wait_daemon_transport(self, timeout: float) -> dict[str, bool]:
        return {"ok": True}

    def ensure_daemon_runtime_permissions(self) -> dict[str, bool]:
        return {"ok": True}

    def _daemon_runtime_epoch(self, **kwargs: Any) -> str:
        return "b" * 64

    def _bootstrap_terminal_result(self, status: Any) -> dict[str, bool]:
        return {"ok": status["state"] == "ready"}

    def _cleanup_host_generated_frida_scripts(self) -> dict[str, bool]:
        return {"ok": True}

    def quiesce_owned_container(self, **kwargs: Any) -> dict[str, bool]:
        self.rootd_running = False
        return {"ok": True}

    def start_owned_container(self, **kwargs: Any) -> dict[str, bool]:
        self.inspection_restart = False
        self.restarted = True
        return {"ok": True}

    def reconcile_proxy_desired(self) -> dict[str, bool]:
        return {"ok": True}

    def data_sentinel(self, *, create: bool) -> dict[str, bool]:
        return {"ok": True}

    def record_control_plane_ready(self) -> dict[str, bool]:
        return {"ok": True}

    def daemon_client(self, **kwargs: Any) -> Any:
        runtime = self
        class Client:
            def read_private_token(self, **kwargs: Any) -> str:
                return "0" * 32

            def bootstrap_reconcile(self, instance: str, epoch: str, timeout_ms: int) -> dict[str, Any]:
                return {"ok": True, "state": "ready", "generation": 1, "runtimeEpoch": epoch}

            def inspection_status(self, **kwargs: Any) -> dict[str, bool]:
                return {"ok": True, "inspectionClean": not (runtime.inspection_active or runtime.inspection_restart),
                        "processesActive": runtime.inspection_active, "restartRequired": runtime.inspection_restart}

            def frida_stop(self) -> dict[str, bool]:
                runtime.inspection_active = False
                runtime.inspection_restart = True
                return {"ok": True}

            def ota_apply(self, channel: str) -> dict[str, bool]:
                manifest = json.loads(runtime.guest_path("/data/local/tmp/xenoid-ota/manifest.json").read_bytes())
                key = runtime.guest_path("/data/local/tmp/xenoid-ota/pubkey.b64")
                if key.exists():
                    require(ota.verify_ota_manifest_signature(manifest, key.read_text().strip()), "daemon manifest signature invalid")
                runtime.guest_path("/data/local/tmp/xenoid-ota/state.json").write_text(
                    json.dumps({"version": manifest["version"], "channel": channel}), encoding="ascii")
                return {"ok": True}
        return Client()


@contract_case("productionTransactionCommitRollbackAndInspectionRestart")
def production_transaction_commit_rollback_and_inspection_restart() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-runtime-") as directory:
        root = Path(directory)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)
        built = _run_make_bundle(artifacts, root / "bundle", extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64})
        require(built.returncode == 0, "transaction bundle creation failed")
        bundle = Path(built.stdout.strip())
        for failure in ("none", "partial-apply", "acceptance"):
            manager = _OtaRuntime(root / failure, artifacts, fail_replace=failure == "partial-apply")
            acceptance_modes: list[str] = []
            def accept(observer: Any, context: Any, expected: Any, mode: str, deadline: Any, progress: Any) -> dict[str, Any]:
                acceptance_modes.append(mode)
                require(manager.rootd_running and not manager.inspection_active and manager.restarted,
                        "acceptance ran before rootd/inspection reconciliation")
                if mode == "ota":
                    for spec in ota.OTA_TARGET_SPECS.values():
                        remote = spec.remote_path or manager.installed_apk
                        require(manager.guest_path(remote).read_bytes() == (artifacts / spec.artifact_path).read_bytes(),
                                f"committed bytes differ for {spec.name}")
                    return {"ok": failure != "acceptance"}
                return {"ok": True}
            with mock.patch("xenoid.live_observe.LiveAcceptance.observe", new=accept):
                applied = manager.apply_ota_bundle(str(bundle), pubkey_b64=_TEST_PUB_B64, require_signature=True)
            require(applied["cleanup"]["ok"] and not list(manager.guest_path("/data/local/tmp").glob(".ota-*")),
                    "guest staging leaked")
            require(not list((manager.context.state_root / "ota/transactions").iterdir()), "committed/rolled-back host backups leaked")
            if failure == "none":
                require(applied["ok"] and applied["signatureVerified"], "valid transaction rejected")
                require(acceptance_modes == ["ota"], "successful OTA triggered rollback")
            else:
                require(not applied["ok"] and applied["rollback"]["ok"], "failure did not roll back")
                for remote, old in manager.old_files.items():
                    require(manager.guest_path(remote).read_bytes() == old, f"rollback lost original {remote}")
                require(manager.guest_path(manager.installed_apk).read_bytes() == b"old-daemon-apk", "rollback lost old APK")
                require(manager.guest_path("/data/local/tmp/xenoid-ota/state.json").read_bytes() == manager.old_state,
                        "rollback changed prior OTA state")
                require(not manager.guest_path("/data/local/tmp/xenoid-ota/manifest.json").exists(), "rollback left new manifest")


@contract_case("productionAdmissionAndReleaseValidator")
def production_admission_and_release_validator() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-admission-") as directory:
        root = Path(directory)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)
        built = _run_make_bundle(artifacts, root / "bundle", extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64})
        bundle = Path(built.stdout.strip())
        manager = _OtaRuntime(root / "runtime", artifacts)
        with mock.patch.dict(os.environ, {ota.OTA_PUBKEY_ENV: _ALT_PUB_B64}):
            rejected = manager.apply_ota_bundle(str(bundle), pubkey_b64="")
            require(rejected["error"] == "ota_signature_invalid" and not manager.commands,
                    "empty key bypassed environment signature policy or mutated guest")
        schema_bundle = _run_make_bundle(artifacts, root / "schema", extra_args=["--min-runtime-schema", "2"])
        rejected = manager.apply_ota_bundle(schema_bundle.stdout.strip(), pubkey_b64=_TEST_PUB_B64)
        require(rejected["error"] == "ota_signature_required", "schema bundle signature admission changed")
        with mock.patch.dict(os.environ, {ota.OTA_PUBKEY_ENV: ""}):
            rejected = manager.apply_ota_bundle(schema_bundle.stdout.strip())
            require(rejected["error"] == "ota_runtime_schema_incompatible" and not manager.commands,
                    "incompatible runtime schema mutated guest")
        with mock.patch.dict(os.environ, {ota.OTA_PUBKEY_ENV: "", ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64}):
            from xenoid import __version__
            made = manager.make_ota_bundle(channel="beta")
            require(made["ok"] and made["version"] == __version__ and made["channel"] == "beta",
                    "production builder defaults/version/channel/signing failed")
        spec = importlib.util.spec_from_file_location("ota_release_validator", ROOT / "scripts/verify-release.py")
        require(spec is not None and spec.loader is not None, "cannot load release validator")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with mock.patch.dict(os.environ, {ota.OTA_PUBKEY_ENV: _TEST_PUB_B64}):
            require(module._ota_payloads_valid(bundle.read_bytes()), "release validator rejected signed seven-target bundle")
        with mock.patch.dict(os.environ, {ota.OTA_PUBKEY_ENV: _ALT_PUB_B64}):
            require(not module._ota_payloads_valid(bundle.read_bytes()), "release validator ignored signature trust")


@contract_case("rollbackCancellationMissingTargetsAndRecoveryRetention")
def rollback_cancellation_missing_targets_and_recovery_retention() -> None:
    with tempfile.TemporaryDirectory(prefix="xenoid-ota-recovery-") as directory:
        root = Path(directory)
        artifacts = root / "artifacts"
        _stage_synthetic_artifacts(artifacts)
        built = _run_make_bundle(artifacts, root / "bundle", extra_env={ota.OTA_SIGNING_KEY_ENV: _TEST_SEED_B64})
        bundle = built.stdout.strip()
        # A target absent before OTA must be removed on rollback, not left installed.
        manager = _OtaRuntime(root / "missing", artifacts, fail_replace=True)
        missing = manager.guest_path("/data/local/tmp/xenoid-profile-helper")
        missing.unlink()
        with mock.patch("xenoid.live_observe.LiveAcceptance.observe", return_value={"ok": True}):
            failed = manager.apply_ota_bundle(bundle, pubkey_b64=_TEST_PUB_B64)
        require(not failed["ok"] and failed["rollback"]["ok"] and not missing.exists(),
                "rollback left a target that did not exist before OTA")
        # Cancellation is re-raised only after original payloads are restored.
        manager = _OtaRuntime(root / "cancel", artifacts)
        def cancelled(observer: Any, context: Any, expected: Any, mode: str, deadline: Any, progress: Any) -> dict[str, bool]:
            if mode == "ota":
                raise KeyboardInterrupt()
            return {"ok": True}
        with mock.patch("xenoid.live_observe.LiveAcceptance.observe", new=cancelled):
            try:
                manager.apply_ota_bundle(bundle, pubkey_b64=_TEST_PUB_B64)
            except KeyboardInterrupt:
                pass
            else:
                raise ContractFailure("OTA swallowed cancellation")
        for remote, old in manager.old_files.items():
            require(manager.guest_path(remote).read_bytes() == old, "cancellation lost pre-OTA bytes")
        # Failed rollback retains private, durable backup objects and blocks a second OTA.
        manager = _OtaRuntime(root / "recover", artifacts, fail_replace=True)
        original_copy = manager._ota_copy
        def broken_restore(source: str, destination: str) -> None:
            if "/rollback-input" in destination:
                raise OSError("injected rollback copy failure")
            original_copy(source, destination)
        with mock.patch.object(manager, "_ota_copy", side_effect=broken_restore), mock.patch(
            "xenoid.live_observe.LiveAcceptance.observe", return_value={"ok": True},
        ):
            failed = manager.apply_ota_bundle(bundle, pubkey_b64=_TEST_PUB_B64)
        require(not failed["rollback"]["ok"] and "input" in failed["rollback"]["failures"], "rollback failure not reported")
        recovery = Path(failed["recoveryPath"])
        require((recovery / "input.backup").read_bytes() == manager.old_files["/data/local/tmp/xenoid-input"],
                "failed rollback discarded backup bytes")
        require((recovery / "input.backup").stat().st_mode & 0o777 == 0o600, "recovery backup is not private")
        second = manager.apply_ota_bundle(bundle, pubkey_b64=_TEST_PUB_B64)
        require(second["error"] == "ota_recovery_required", "second OTA ignored pending recovery")


def main() -> int:
    selected = sys.argv[1:]
    unknown = [name for name in selected if name not in CASES]
    if unknown:
        print(json.dumps({"ok": False, "error": "unknown_case", "cases": unknown}))
        return 2
    ok, results = True, []
    for name in selected or list(CASES):
        try:
            CASES[name]()
            results.append({"name": name, "ok": True})
        except Exception as exc:
            ok = False
            results.append({
                "name": name,
                "ok": False,
                "error": type(exc).__name__,
                "detail": str(exc)[:300],
            })
    print(json.dumps({
        "schema": "dev.xenoid.ota-contract/v1",
        "ok": ok,
        "cases": results,
    }, separators=(",", ":"), sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
