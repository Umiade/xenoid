#!/usr/bin/env python3
"""Scoped, runtime-free GNSS mathematics and location ownership contracts."""
from __future__ import annotations
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from xenoid.location import (GNSS_FIELDS, LocationError, LocationStateStore,
                             default_gnss, gnss_digest, convergence_action, validate_gnss)
INSTANCE = "123e4567-e89b-42d3-a456-426614174000"


def expect(action, code="location_coords_invalid"):
    try:
        action()
    except LocationError as exc:
        assert exc.code == code, exc.code
    else:
        raise AssertionError("malformed coordinates accepted")


def run():
    for key in GNSS_FIELDS:
        for malformed in (True, False, None, "1", [], {}, float("nan"), float("inf"), -float("inf")):
            payload = default_gnss("SG")
            payload[key] = malformed
            expect(lambda: validate_gnss(payload))
    for latitude, longitude, accuracy in ((90.00001, 0, 5), (-90.00001, 0, 5),
                                          (0, 180.00001, 5), (0, -180.00001, 5),
                                          (0, 0, 0.999), (0, 0, 500.001)):
        payload = default_gnss("SG")
        payload.update(latitude=latitude, longitude=longitude, accuracyM=accuracy)
        expect(lambda: validate_gnss(payload))
    for latitude, longitude, accuracy in ((-90, -180, 1), (90, 180, 500)):
        payload = default_gnss("SG")
        payload.update(latitude=latitude, longitude=longitude, accuracyM=accuracy)
        assert validate_gnss(payload)["accuracyM"] == accuracy
    with tempfile.TemporaryDirectory() as directory:
        store = LocationStateStore(Path(directory))
        state, created = store.ensure(INSTANCE)
        assert created and store.target_gnss(state) == default_gnss("SG")
        profile = store.target_profile(state)
        state, changed = store.set_coords(1.3, 103.9, altitude_m=17, accuracy_m=2)
        assert changed and store.target_profile(state) == profile
        assert store.load() == state
        assert store.path.stat().st_mode & 0o777 == 0o600
        assert store.gnss_request(state) == {"latitude": 1.3, "longitude": 103.9,
                                           "altitudeM": 17.0, "accuracyM": 2.0,
                                           "countryCode": "SG", "profileDigest": profile["identityDigest"]}
        assert not store.set_coords(1.3, 103.9, altitude_m=17, accuracy_m=2)[1]
        before = store.path.read_bytes()
        expect(lambda: store.set_coords(float("nan"), 103.9))
        assert store.path.read_bytes() == before
        state, _ = store.set_desired("SG")
        coords = state["gnss"]
        store.mark_staged("a" * 64); store.arm_restart(); store.mark_restarted("b" * 64)
        restarted = store.load()
        stale = {"profileDigest": profile["identityDigest"], "state": "staged", "runtimeEpoch": "b" * 64,
                 "gnssDigest": "0" * 64}
        action = convergence_action(restarted, stale, "b" * 64)
        assert action == {"step": "stage", "country": "SG", "recreate": False}
        state = store.promote("b" * 64)
        assert state["gnss"] == coords
        android = {"profileDigest": profile["identityDigest"], "state": "active", "runtimeEpoch": "b" * 64,
                   "gnssDigest": gnss_digest(store.target_gnss(state))}
        assert convergence_action(state, android, "b" * 64)["step"] == "noop"
        android["gnssDigest"] = "0" * 64
        assert convergence_action(state, android, "b" * 64)["restage"] is True
        rotated = store.rotate_sim_identity(sim_epoch="c" * 32)
        assert rotated["gnss"] == coords
        state, _ = store.set_desired("US")
        assert store.target_gnss(state) == default_gnss("US") and state["gnss"]["countryCode"] == "US"
        state, _ = store.set_desired("SG")
        assert store.target_gnss(state) == default_gnss("SG")
        raw = store.load(); raw.pop("gnss")
        store.path.write_text(json.dumps(raw)); store.path.chmod(0o600)
        restored = store.load()
        assert restored["gnss"]["coordinates"] == default_gnss("SG")
        assert restored["pending"] == raw["pending"] and restored["masterSeed"] == raw["masterSeed"]
        raw = restored; raw["gnss"]["countryCode"] = "US"
        store.path.write_text(json.dumps(raw))
        expect(store.load, "location_state_invalid")
    with tempfile.TemporaryDirectory() as directory:
        compiler = os.environ.get("CXX") or shutil.which("c++")
        assert compiler, "host C++ compiler required"
        executable = Path(directory) / "gnss-model-test"
        subprocess.run([compiler, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
                        "-I" + str(ROOT / "native/xenoid-gnsshal"),
                        str(ROOT / "native/xenoid-gnsshal/gnss_model.cpp"),
                        str(ROOT / "native/xenoid-gnsshal/tests/gnss_model_test.cpp"),
                        "-o", str(executable)], check=True, timeout=20)
        subprocess.run([str(executable)], check=True, timeout=5)
    print(json.dumps({"ok": True, "schema": "dev.xenoid.gnss-location-contract/v1"}))


if __name__ == "__main__":
    run()
