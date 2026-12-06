#!/usr/bin/env python3
"""Runtime-free tests of the local Android instrumentation runner."""
from __future__ import annotations

import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from xenoid import instrumentation
from xenoid.config import InstanceError

RUNNER = "example.product.test/android.test.InstrumentationTestRunner"
PNG = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
                    "0000000d4944415408d763f8cfc0f01f00050001ff89993d1d0000000049454e44ae426082")


def status(code: int, cls: str, test: str, **values: str) -> str:
    bundle = {"class": cls, "test": test, **values}
    return "".join(f"INSTRUMENTATION_STATUS: {key}={value}\n" for key, value in bundle.items()) + (
        f"INSTRUMENTATION_STATUS_CODE: {code}\n"
    )


def finish(code: int = -1, stream: str = "Time: 0.025\n\nOK (1 test)") -> str:
    return f"INSTRUMENTATION_RESULT: stream=\n{stream}\nINSTRUMENTATION_CODE: {code}\n"


PASS = status(0, "example.product.HealthTest", "starts", numtests="1") + finish()


def reply(stdout: str = "", *, stderr: str = "", returncode: int = 0) -> dict:
    return {"ok": returncode == 0, "returncode": returncode, "stdout": stdout, "stderr": stderr}


class Device:
    def __init__(self) -> None:
        self.events: list[tuple[str, object]] = []
        self.staged: dict[str, str] = {}
        self.uploads: list[str] = []
        self.inventory = ""
        self.packages_before = "package:/data/app/old/base.apk=example.old.test\n"
        self.packages_after = self.packages_before + "package:/data/app/new==/base.apk=example.product.test\n"
        self.installed_test = False
        self.fail_upload = 0
        self.fail_install = 0
        self.fail_cleanup = False
        self.screenshot_failure = False
        self.am = reply(PASS)
        self.on_am = None
        self.logcat = ""
        self.pid = ""

    def adb(self, argv: list[str], timeout: int, **_capture) -> dict:
        if not 0 < timeout <= 3600:
            raise AssertionError(f"command has no valid timeout: {argv[:3]}")
        if argv[0] == "push":
            guest = argv[-1]
            self.events.append(("push", guest))
            if not Path(argv[1]).is_absolute() or guest in self.staged:
                raise AssertionError("invalid APK staging")
            self.uploads.append(guest)
            self.staged[guest] = Path(argv[1]).name
            return reply(returncode=int(len(self.uploads) == self.fail_upload))
        if argv[:3] == ["shell", "rm", "-f"]:
            paths = argv[4:] if argv[3] == "--" else argv[3:]
            self.events.append(("cleanup", paths))
            if self.fail_cleanup:
                return reply(returncode=1)
            for path in paths:
                self.staged.pop(path, None)
            return reply()
        if argv == ["shell", "pm", "list", "packages", "-f", "--user", "0"]:
            return reply(self.packages_after if self.installed_test else self.packages_before)
        if argv == ["shell", "pm", "list", "instrumentation"]:
            return reply(self.inventory)
        if argv[:3] == ["shell", "am", "instrument"]:
            if self.staged:
                raise AssertionError("staged APKs were not removed before the test ran")
            self.events.append(("instrument", shlex.split(" ".join(argv[1:]))))
            if self.on_am is not None:
                self.on_am()
            return self.am
        if argv[:2] == ["shell", "pidof"]:
            return reply(self.pid, returncode=0 if self.pid else 1)
        if argv[:2] == ["shell", "logcat"]:
            self.events.append(("logcat", None))
            return reply(self.logcat)
        raise AssertionError(f"unexpected ADB command: {argv[:3]}")

    def app_install(self, path: str) -> dict:
        self.events.append(("install", path))
        count = sum(event == "install" for event, _ in self.events)
        if count == self.fail_install:
            raise InstanceError("daemon_unreachable")
        if self.staged[path].startswith("test"):
            self.installed_test = True
            return {"ok": True}
        return {"ok": True, "package": "example.product"}

    def screenshot(self) -> bytes:
        self.events.append(("screenshot", None))
        if self.screenshot_failure:
            raise InstanceError("daemon_unreachable")
        return PNG


class InstrumentationTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="xenoid-instrument-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.app = self.root / "app build.apk"
        self.test = self.root / "test build.apk"
        self.app.write_bytes(b"app APK fixture")
        self.test.write_bytes(b"test APK fixture")
        self.device = Device()
        self.runner = instrumentation.InstrumentationRunner(self.device, self.device)

    def run_test(self, **kwargs) -> dict:
        kwargs.setdefault("runner", RUNNER)
        return self.runner.run(self.app, self.test, **kwargs)

    def test_parses_multiple_classes_and_terminal_statuses(self) -> None:
        alpha, beta = "example.product.AlphaTest", "example.product.BetaTest"
        stack = "java.lang.AssertionError: expected <a> = actual \"b\"\n\tat Beta.check(Beta.java:4)\n\nCaused by: java.lang.IllegalStateException"
        self.device.am = reply(("runner comment\n"
                                + status(1, beta, "checks", numtests="5")
                                + status(2, beta, "checks", stream="still running")
                                + status(1, alpha, "starts")
                                + status(0, alpha, "starts", duration_ms="10")
                                + status(-2, beta, "checks", stack=stack)
                                + status(-3, alpha, "ignored")
                                + status(-4, alpha, "assumption", stack="org.junit.AssumptionViolatedException: no camera")
                                + status(-1, beta, "io", shortMsg="test crashed")
                                + finish(stream="Time: 1.375\n\nFAILURES!!!")
                                + "cleanup comment\n").replace("\n", "\r\n"),
                               stderr="INSTRUMENTATION_CODE: 0\n")
        report = self.run_test()
        self.assertEqual(report["schema"], "dev.xenoid.instrumentation/v1")
        self.assertEqual((report["status"], report["exitCode"], report["instrumentationCode"], report["adbReturnCode"]),
                         ("failed", 1, -1, 0))
        self.assertEqual(report["reportedDurationSeconds"], 1.375)
        self.assertEqual(report["summary"], {"tests": 5, "expectedTests": 5, "passed": 1,
                                             "failures": 1, "errors": 1, "skipped": 2})
        self.assertEqual(report["comments"], ["runner comment", "cleanup comment"])
        self.assertEqual([suite["name"] for suite in report["suites"]], [alpha, beta])
        cases = {case["name"]: case for suite in report["suites"] for case in suite["cases"]}
        self.assertEqual(cases["checks"]["stack"], stack)
        self.assertEqual(cases["checks"]["message"], 'expected <a> = actual "b"')
        self.assertEqual(cases["starts"]["durationSeconds"], 0.01)
        self.assertEqual(cases["ignored"]["statusCode"], -3)
        self.assertEqual(cases["assumption"]["statusCode"], -4)
        self.assertEqual(cases["io"]["message"], "test crashed")

    def test_restores_before_upload_with_shell_safe_arguments(self) -> None:
        def restore(name: str) -> dict:
            self.device.events.append(("restore", name))
            return {"ok": True}

        self.runner = instrumentation.InstrumentationRunner(self.device, self.device, restore)
        literal = "value ' ; $(echo never) & café"
        report = self.run_test(runner="package/android.test.InstrumentationTestRunner", snapshot="base-clean",
                               args=[f"other={literal}", "empty="])
        self.assertTrue(report["ok"])
        self.assertEqual(self.device.events[0], ("restore", "base-clean"))
        self.assertEqual(self.device.events[-1][1], ["am", "instrument", "-w", "-r", "-e", "empty", "",
                                                    "-e", "other", literal, report["runner"]])
        self.assertEqual(len(set(self.device.uploads)), 2)
        for name in self.device.uploads:
            self.assertRegex(name, r"^/data/local/tmp/\.apk-upload-[0-9a-f]{32}\.apk$")
        self.assertEqual(self.device.staged, {})

    def test_crash_with_open_case_writes_error(self) -> None:
        path = self.root / "junit.xml"
        self.device.am = reply(status(1, "example.product.CrashTest", "terminates")
                               + "INSTRUMENTATION_RESULT: shortMsg=Process crashed.\nINSTRUMENTATION_CODE: 0\n")
        report = self.run_test(junit_out=path)
        self.assertEqual(report["status"], "crashed")
        self.assertEqual(report["summary"]["errors"], 1)
        error = ET.parse(path).find("./testsuite/testcase/error")
        self.assertEqual(error.get("message"), "Process crashed.")
        self.assertEqual(ET.parse(path).find("./testsuite/testcase").get("name"), "terminates")

    def test_start_failure_uses_android_error_from_stderr(self) -> None:
        self.device.am = reply(stderr="android.util.AndroidException: INSTRUMENTATION_FAILED: no runner found\n",
                               returncode=1)
        report = self.run_test()
        self.assertEqual(report["status"], "crashed")
        self.assertEqual(report["suites"][0]["cases"][0]["message"], "no runner found")
        self.assertFalse(self.device.staged)

    def test_timeout_keeps_partial_outcomes(self) -> None:
        partial = status(0, "example.product.WaitTest", "ready") + status(1, "example.product.WaitTest", "hangs")
        self.device.am = {**reply(partial, returncode=-15), "state": "timed_out"}
        for raised in (False, True):
            with self.subTest(raised=raised):
                if raised:
                    def expire() -> None:
                        raise subprocess.TimeoutExpired("adb", 1, output=partial.encode())
                    self.device.on_am = expire
                report = self.run_test(timeout_seconds=1)
                self.assertEqual((report["status"], report["exitCode"], report["timedOut"]), ("timed_out", 124, True))
                self.assertEqual(report["summary"]["passed"], 1)
                self.assertEqual(report["summary"]["errors"], 1)
                self.assertEqual(report["suites"][0]["cases"][0]["type"], "InstrumentationTimeout")
                self.assertIn("test=ready", report["rawOutput"])
                self.assertFalse(self.device.staged)

    def test_missing_footer_and_truncated_output_are_not_success(self) -> None:
        for output, passed in ((reply(status(0, "Example", "test")), 1),
                               ({**reply(PASS), "stdoutTruncated": True}, 0)):
            with self.subTest(output=output):
                self.device.am = output
                report = self.run_test()
                self.assertFalse(report["ok"])
                self.assertEqual(report["summary"]["passed"], passed)
                self.assertEqual(report["summary"]["errors"], 1)

    def test_staging_cleanup_even_when_upload_or_install_fails(self) -> None:
        for phase, n, code in (("upload", 1, "apk_upload_failed"), ("upload", 2, "apk_upload_failed"),
                               ("install", 1, "daemon_unreachable"), ("install", 2, "daemon_unreachable")):
            with self.subTest(phase=phase, n=n):
                self.device = Device()
                setattr(self.device, "fail_" + phase, n)
                self.runner = instrumentation.InstrumentationRunner(self.device, self.device)
                with self.assertRaises(InstanceError) as caught:
                    self.run_test()
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(self.device.events[-1], ("cleanup", self.device.uploads))
                self.assertFalse(self.device.staged)

    def test_failed_cleanup_prevents_running(self) -> None:
        self.device.fail_cleanup = True
        with self.assertRaises(InstanceError) as caught:
            self.run_test()
        self.assertEqual(caught.exception.code, "apk_cleanup_failed")
        self.assertEqual(self.device.events[-1], ("cleanup", self.device.uploads))

    def test_restore_failure_does_not_upload(self) -> None:
        self.runner = instrumentation.InstrumentationRunner(self.device, self.device, lambda _name: {"ok": False})
        with self.assertRaises(InstanceError) as caught:
            self.run_test(snapshot="base")
        self.assertEqual(caught.exception.code, "snapshot_restore_failed")
        self.assertEqual(self.device.events, [])

    def test_infers_new_runner_without_selecting_an_old_runner(self) -> None:
        old = "instrumentation:example.old.test/.Runner (target=example.old)\n"
        new = f"instrumentation:{RUNNER} (target=example.product)\n"
        self.device.inventory = old + new
        with patch.object(instrumentation, "_apkanalyzer", return_value=None):
            report = self.run_test(runner=None)
        self.assertEqual(report["runner"], RUNNER)
        self.assertTrue(report["ok"])

    def test_infers_runner_after_reinstall(self) -> None:
        self.device.packages_before += "package:/data/app/previous==/base.apk=example.product.test\n"
        self.device.inventory = f"instrumentation:{RUNNER} (target=example.product)\n"
        with patch.object(instrumentation, "_apkanalyzer", return_value=None):
            report = self.run_test(runner=None)
        self.assertEqual(report["runner"], RUNNER)
        self.assertTrue(report["ok"])

    def test_unchanged_or_ambiguous_inventory_requires_explicit_runner(self) -> None:
        old = "instrumentation:example.old.test/.Runner (target=example.old)\n"
        new = f"instrumentation:{RUNNER} (target=example.product)\n"
        other = "instrumentation:example.product.test/.SecondRunner (target=example.product)\n"
        for after, code in ((old, "runner_not_found"), (old + new + other, "runner_ambiguous")):
            with self.subTest(code=code), patch.object(instrumentation, "_apkanalyzer", return_value=None):
                self.device.installed_test = False
                self.device.inventory = after
                with self.assertRaises(InstanceError) as caught:
                    self.run_test(runner=None)
                self.assertEqual(caught.exception.code, code)
                self.assertFalse(self.device.staged)
                self.assertFalse(any(event == "instrument" for event, _ in self.device.events))

    def test_apkanalyzer_parses_test_only_manifest_component(self) -> None:
        tool = self.root / "fake-apkanalyzer"
        manifest = ('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                    'package="example.product.test"><instrumentation android:name=".Outer$Runner" '
                    'android:targetPackage="example.product" /></manifest>')
        tool.write_text(f"#!/usr/bin/env python3\nimport sys\nassert sys.argv[1:] == {['manifest', 'print', str(self.test)]!r}\n"
                        f"print({manifest!r})\n", encoding="utf-8")
        tool.chmod(0o700)
        with patch.object(instrumentation, "_apkanalyzer", return_value=str(tool)):
            report = self.run_test(runner=None)
        self.assertEqual(report["runner"], "example.product.test/.Outer$Runner")
        self.assertEqual(self.device.events[-1][1][-1], report["runner"])

    def test_junit_escaping_and_atomic_replacement(self) -> None:
        path = self.root / "reports" / "junit.xml"
        cls = "example.product.XML<Tests>"
        name = 'test[<foo & "bar">]'
        message = 'expected "<surface>" & got unexpected'
        self.device.am = reply(status(-2, cls, name, stack=f"java.lang.AssertionError: {message}\n\tat X.java:5\ufffe")
                               + status(-3, cls, "skips") + finish())
        self.run_test(junit_out=path)
        original = path.read_bytes()
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        testsuite = ET.fromstring(original).find("testsuite")
        self.assertNotIn("timestamp", testsuite.attrib)
        self.assertEqual(testsuite.get("name"), cls)
        self.assertEqual(testsuite.find("testcase/skipped").tag, "skipped")
        case = next(case for case in testsuite.findall("testcase") if case.get("name") == name)
        self.assertEqual(case.find("failure").get("message"), message)
        self.assertIn("\tat X.java:5", case.find("failure").text)
        self.run_test(junit_out=path)
        self.assertEqual(path.read_bytes(), original)
        self.device.am = reply(PASS)
        with patch.object(instrumentation.os, "replace", side_effect=OSError("simulated rename failure")):
            with self.assertRaises(InstanceError):
                self.run_test(junit_out=path)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(list(path.parent.iterdir()), [path])

    def test_failure_artifacts_are_filtered_and_redacted(self) -> None:
        artifacts = self.root / "failure"
        junit = self.root / "junit.xml"
        marker = "fixture-argument-not-for-reports"
        self.device.am = reply(status(-2, "example.product.X", "checks", stack="AssertionError: " + marker) + finish())
        self.device.logcat = ("05-01 12:00:00.000  101  101 E AndroidRuntime: FATAL EXCEPTION: main\n"
                              "05-01 12:00:00.000  101  101 E AndroidRuntime: Process: example.product, PID: 101\n"
                              f"05-01 12:00:00.001  101  101 E AndroidRuntime: assertion {marker}\n"
                              "05-01 12:00:00.003  202  202 I Other: unrelated noise\n")
        report = self.run_test(args={"sessionToken": marker}, junit_out=junit, artifacts_dir=artifacts)
        self.assertFalse(report["ok"])
        self.assertEqual((artifacts / "failure.png").read_bytes(), PNG)
        log = (artifacts / "logcat.txt").read_text()
        self.assertIn("Process: example.product", log)
        self.assertIn("FATAL EXCEPTION: main", log)
        self.assertIn("assertion [REDACTED]", log)
        self.assertNotIn("unrelated noise", log)
        for text in (repr(report), junit.read_text(), log):
            self.assertNotIn(marker, text)
        self.assertNotIn("command", report)
        self.assertEqual(set(artifacts.iterdir()), {artifacts / "failure.png", artifacts / "logcat.txt"})

    def test_screenshot_error_does_not_prevent_logcat_capture(self) -> None:
        self.device.am = reply("INSTRUMENTATION_ABORTED: could not start\n", returncode=1)
        self.device.screenshot_failure = True
        path = self.root / "failure"
        report = self.run_test(artifacts_dir=path)
        self.assertFalse(report["artifacts"]["failure.png"]["ok"])
        self.assertTrue((path / "logcat.txt").is_file())

    def test_output_is_byte_bounded_and_fails_closed(self) -> None:
        self.device.am = reply(PASS + "é" * (1024 * 1024 + 1))
        report = self.run_test()
        self.assertLessEqual(len(report["rawOutput"].encode("utf-8")), 2 * 1024 * 1024)
        self.assertTrue(report["rawOutputTruncated"])
        self.assertFalse(report["ok"])

    def test_invalid_inputs_cause_no_device_side_effects(self) -> None:
        hardlink = self.root / "same.apk"
        os.link(self.app, hardlink)
        empty = self.root / "empty.apk"
        empty.touch()
        for app, test, options in (
            (self.app, self.app, {}), (self.app, hardlink, {}), (self.app, empty, {}),
            (self.root, self.test, {}), (self.root / "missing.apk", self.test, {}),
            (self.app, self.test, {"runner": "example.product/.Runner;reboot"}),
            (self.app, self.test, {"args": ["a=1", "a=2"]}),
            (self.app, self.test, {"args": ["missing"]}),
            (self.app, self.test, {"args": {f"k{i}": "" for i in range(65)}}),
            (self.app, self.test, {"args": {"k" * 129: ""}}),
            (self.app, self.test, {"args": {"key": "é" * 513}}),
            (self.app, self.test, {"args": {"key": "a\ncommand"}}),
            (self.app, self.test, {"snapshot": "../escape"}),
            (self.app, self.test, {"timeout_seconds": True}),
            (self.app, self.test, {"timeout_seconds": 0}),
            (self.app, self.test, {"timeout_seconds": 3601}),
            (self.app, self.test, {"junit_out": self.app}),
            (self.app, self.test, {"junit_out": self.root / "out" / "failure.png", "artifacts_dir": self.root / "out"}),
            (self.app, self.test, {"junit_out": self.root / "out" / "Failure.png", "artifacts_dir": self.root / "out"}),
        ):
            with self.subTest(options=options), self.assertRaises(InstanceError):
                self.runner.run(app, test, **options)
        self.assertEqual(self.device.events, [])

    def test_report_does_not_follow_symlink_paths(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        original = outside / "baseline.xml"
        original.write_text("intact")
        link = self.root / "link"
        link.symlink_to(outside, target_is_directory=True)
        leaf = self.root / "junit.xml"
        leaf.symlink_to(original)
        for path in (leaf, link / "new" / "junit.xml"):
            with self.subTest(path=path), self.assertRaises(InstanceError):
                self.run_test(junit_out=path)
        self.assertEqual(self.device.events, [])
        self.assertEqual(original.read_text(), "intact")
        self.assertEqual(list(outside.iterdir()), [original])


if __name__ == "__main__":
    unittest.main()
