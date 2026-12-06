"""Run Android instrumentation against an owned instance for a local CI job."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import sys
import time
from typing import Any, Iterator, Optional, Union
import xml.etree.ElementTree as ET

from .config import InstanceError
from .process import Redactor, run_bounded
from .util import android_sdk_dir, bounded_timeout, which

INSTRUMENTATION_SCHEMA = "dev.xenoid.instrumentation/v1"
_MAX_OUTPUT = 2 * 1024 * 1024
_MAX_INFERENCE = 256 * 1024
_MAX_LOGCAT = 1024 * 1024
_PNG = b"\x89PNG\r\n\x1a\n"
_PACKAGE = r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*"
_CLASS_PART = r"[A-Za-z_$][A-Za-z0-9_$]*"
_COMPONENT = re.compile(rf"({_PACKAGE})/(\.?{_CLASS_PART}(?:\.{_CLASS_PART})*)")
_PACKAGE_NAME = re.compile(_PACKAGE)
_INSTALLED_RUNNER = re.compile(rf"instrumentation:([^\s]+)\s+\(target=({_PACKAGE})\)")
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")
_XML_ILLEGAL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_SNAPSHOT = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_SECRET_KEY = re.compile(r"auth|credential|password|passwd|secret|cookie|session|token|(?:api|access)[_-]?key", re.I)
_CREDENTIAL = re.compile(
    r"(\bauthorization[\"']?[ \t]*[:=][ \t]*(?:(?:bearer|basic|token)[ \t]+)?|"
    r"\b(?:bearer|basic)[ \t]+|(?<![\w-])[\w-]{0,64}"
    r"(?:password|passwd|secret|cookie|token|credential|(?:api|access)[_-]?key)"
    r"[\"']?[ \t]*[:=][ \t]*)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"'&,;]+)",
    re.I,
)
_KEY_BLOCK = re.compile(
    r"-----BEGIN " + r"([A-Z ]*PRIVATE KEY)-----[\s\S]*?(?:-----END \1-----|\Z)"
    r"|<" + r"Keybox\b[\s\S]*?(?:</Keybox>|\Z)", re.I
)
_KNOWN_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|(?:gh[pousr]_|github_pat_|npm_|AIza|xox[aboprs]-|sk-|(?:sk|rk)_(?:live|test)_)"
    r"[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)"
)
_HOST_PATH = re.compile(
    r"(?:" + "|".join(map(re.escape, ("/" + "Users/", "/" + "home/", "/Vol" + "umes/", "/private/var/" + "folders/")))
    + r")[^\s\"'<>`]+"
)
_LOG_LINE = re.compile(r"^\d\d-\d\d\s+\d\d:\d\d:\d\d\.\d+\s+(\d+)\s+\d+\s+[VDIWEFA]\s+([^:]+):")
_LOG_TAGS = frozenset({"TestRunner", "AndroidJUnitRunner", "Instrumentation"})
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_STATUS = {0: "passed", -1: "error", -2: "failure", -3: "skipped", -4: "skipped"}


class InstrumentationError(InstanceError):
    """Invalid input or a setup/output failure before a report could be returned."""

    def as_dict(self) -> dict[str, Any]:
        return {**super().as_dict(), "schema": INSTRUMENTATION_SCHEMA}


def _path(value: Union[str, Path]) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip() or "\x00" in str(value):
        raise InstrumentationError("invalid_path", "expected a nonempty host path")
    try:
        path = Path(value).expanduser()
    except RuntimeError:
        raise InstrumentationError("invalid_path", "host path could not be expanded") from None
    path = path if path.is_absolute() else Path.cwd() / path
    # Darwin's system aliases are fixed; never follow arbitrary output symlinks.
    if sys.platform == "darwin" and path.anchor == "/" and path.parts[1:2] in (("tmp",), ("var",)):
        path = Path("/private") / path.relative_to("/")
    return path


def _apk(value: Union[str, Path], label: str) -> tuple[Path, os.stat_result]:
    path = _path(value)
    try:
        info = path.lstat()
        if stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 1024 ** 3:
            return path.resolve(strict=True), info
    except (OSError, RuntimeError):
        pass
    raise InstrumentationError("invalid_apk", f"{label} must be a nonempty regular APK file of at most 1 GiB")


@contextmanager
def _open_directory(path: Path, *, create: bool) -> Iterator[Optional[int]]:
    fd = os.open(path.anchor, _DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _output_stat(fd: int, filename: str) -> Optional[os.stat_result]:
    try:
        info = os.stat(filename, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise InstrumentationError("unsafe_output_path", "output must be a regular file, not a symlink")
    return info


def _validate_outputs(paths: list[Path], inputs: tuple[os.stat_result, ...]) -> None:
    seen = list(inputs)
    normalized: list[tuple[str, ...]] = []
    for path in paths:
        # Portable CI output names cannot alias on case-insensitive volumes.
        parts = tuple(part.casefold() for part in path.parts)
        if not path.name or ".." in path.parts or any(
            parts[:len(other)] == other or other[:len(parts)] == parts for other in normalized
        ):
            raise InstrumentationError("unsafe_output_path", "output paths must be distinct files without parent traversal")
        normalized.append(parts)
        try:
            with _open_directory(path.parent, create=False) as fd:
                info = _output_stat(fd, path.name) if fd is not None else None
        except OSError:
            raise InstrumentationError("unsafe_output_path", "output directory is not safe") from None
        if info is not None:
            if any(os.path.samestat(info, previous) for previous in seen):
                raise InstrumentationError("unsafe_output_path", "output must not alias another file")
            seen.append(info)


def _atomic_write(path: Path, data: bytes) -> None:
    try:
        with _open_directory(path.parent, create=True) as directory:
            assert directory is not None
            _output_stat(directory, path.name)
            name = f".instrument-{secrets.token_hex(12)}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(name, flags, 0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                _output_stat(directory, path.name)
                os.replace(name, path.name, src_dir_fd=directory, dst_dir_fd=directory)
            except BaseException:
                try:
                    os.unlink(name, dir_fd=directory)
                except FileNotFoundError:
                    pass
                raise
    except OSError:
        raise InstrumentationError("instrumentation_output_write_failed", "could not write instrumentation output") from None


def _component(value: Any) -> Optional[re.Match[str]]:
    match = _COMPONENT.fullmatch(value) if isinstance(value, str) and 0 < len(value) <= 512 else None
    return match if match and len(match[1]) <= 255 and len(match[2]) <= 255 else None


def _package(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and len(value) <= 255 and _PACKAGE_NAME.fullmatch(value) else None


def _arg_pairs(args: Optional[Union[Mapping[str, str], Sequence[str]]]) -> dict[str, str]:
    if args is None:
        return {}
    if isinstance(args, Mapping) and len(args) <= 64:
        pairs = args.items()
    elif isinstance(args, Sequence) and not isinstance(args, (str, bytes, bytearray)) and len(args) <= 64:
        pairs = []
        for item in args:
            if not isinstance(item, str) or "=" not in item:
                raise InstrumentationError("invalid_instrumentation_args", "arguments must be KEY=VALUE")
            pairs.append(tuple(item.split("=", 1)))
    else:
        raise InstrumentationError("invalid_instrumentation_args", "expected at most 64 arguments")
    result: dict[str, str] = {}
    for key, value in pairs:
        if not isinstance(key, str) or not _KEY.fullmatch(key) or key in result:
            raise InstrumentationError("invalid_instrumentation_args", "argument key is invalid or duplicated")
        if (not isinstance(value, str) or len(value) > 1024 or _CONTROL.search(value)
                or len(value.encode("utf-8")) > 1024):
            raise InstrumentationError("invalid_instrumentation_args", "argument value must be at most 1024 UTF-8 bytes without controls")
        result[key] = value
    return result


def _shell_args(args: Mapping[str, str]) -> list[str]:
    # adb concatenates shell argv before sending it to Android; quote each value.
    parts = []
    for key, value in sorted(args.items()):
        parts.extend(("-e", key, shlex.quote(value)))
    if sum(len(part.encode("utf-8")) + 1 for part in parts) > 60 * 1024:
        raise InstrumentationError("invalid_instrumentation_args", "quoted arguments exceed the ADB command limit")
    return parts


def _limit(text: str, limit: int) -> tuple[str, bool]:
    if text.isascii():
        return text[:limit], len(text) > limit
    encoded = text[:limit].encode("utf-8", errors="replace")
    return encoded[:limit].decode("utf-8", errors="ignore"), len(encoded) > limit or len(text) > limit


def _text(source: Any) -> str:
    if isinstance(source, bytes):
        return source.decode("utf-8", errors="replace")
    return source if isinstance(source, str) else ""


def _redactor(args: Mapping[str, str]) -> Callable[[str], str]:
    values = sorted({value for key, value in args.items() if value and _SECRET_KEY.search(key)},
                    key=lambda v: (-len(v), v))
    known = re.compile("|".join(map(re.escape, values))) if values else None
    redact = Redactor()

    def clean(text: str) -> str:
        text = _KEY_BLOCK.sub("[REDACTED]", text)
        text = _CREDENTIAL.sub(r"\1[REDACTED]", text)
        text = redact(_HOST_PATH.sub("[REDACTED_PATH]", _KNOWN_TOKEN.sub("[REDACTED]", text)))
        return known.sub("[REDACTED]", text) if known is not None else text

    return clean


def _integer(text: str) -> Optional[int]:
    value = text.strip()
    return int(value) if re.fullmatch(r"-?[0-9]{1,10}", value) else None


def _seconds(text: str) -> Optional[float]:
    if not text or len(text) > 32:
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    return value if math.isfinite(value) and 0 <= value <= 2 ** 31 else None


def _instrumentation_events(stdout: str) -> Iterator[tuple[str, Any]]:
    status: dict[str, str] = {}
    result: dict[str, str] = {}
    bundle: Optional[dict[str, str]] = None
    key = ""
    value: list[str] = []
    for line in stdout.splitlines():
        prefix, sep, payload = line.partition(":")
        if sep and prefix in {"INSTRUMENTATION_STATUS", "INSTRUMENTATION_RESULT", "INSTRUMENTATION_STATUS_CODE",
                              "INSTRUMENTATION_CODE", "INSTRUMENTATION_FAILED", "INSTRUMENTATION_ABORTED"}:
            if bundle is not None and key:
                bundle[key] = "\n".join(value)
            bundle = None
            payload = payload.removeprefix(" ")
            if prefix in ("INSTRUMENTATION_STATUS", "INSTRUMENTATION_RESULT"):
                bundle = status if prefix == "INSTRUMENTATION_STATUS" else result
                key, equals, first = payload.partition("=")
                key = key if equals else ""
                value = [first]
            elif prefix == "INSTRUMENTATION_STATUS_CODE":
                yield "status", (_integer(payload), status)
                status = {}
            elif prefix == "INSTRUMENTATION_CODE":
                yield "code", _integer(payload)
            else:
                yield "failed", payload
        elif bundle is not None and key in {"stack", "stream", "shortMsg", "longMsg", "Error"}:
            value.append(line)
        elif line.strip():
            yield "comment", line
    if bundle is not None and key:
        bundle[key] = "\n".join(value)
    yield "result", result


def _case(class_name: str, test: str, code: Optional[int], bundle: Mapping[str, str],
          clean: Callable[[str], str], *, issue: Optional[tuple[str, str]] = None) -> dict[str, Any]:
    outcome = _STATUS.get(code, "error")
    seconds = _seconds(bundle.get("time", ""))
    millis = _seconds(bundle.get("duration_ms", "")) if seconds is None else None
    case = {
        "className": _limit(clean(class_name), 1024)[0], "name": _limit(clean(test), 1024)[0],
        "status": outcome, "statusCode": code,
        "durationSeconds": seconds if seconds is not None else (millis or 0) / 1000,
    }
    if outcome != "passed":
        if issue is None:
            stack = bundle.get("stack", "").strip("\n")
            first = stack.split("\n", 1)[0].strip()
            kind, _, message = first.partition(":")
            if not re.fullmatch(r"[\w.$]*(?:Exception|Error|Throwable|Failure)", kind):
                kind = {"failure": "AssertionError", "error": "InstrumentationError", "skipped": "Ignored"}[outcome]
                message = first
            if code == -4 and not first:
                kind = "AssumptionViolatedException"
            message = message.strip() or bundle.get("longMsg") or bundle.get("shortMsg") or first
            issue = _limit(clean(kind), 1024)[0], _limit(clean(message), 8192)[0]
            if stack:
                case["stack"] = _limit(clean(stack), 64 * 1024)[0]
        case.update(type=issue[0], message=issue[1])
    return case


def _failure_line(stream: str) -> Optional[str]:
    for line in stream.splitlines():
        _, marker, message = line.partition("INSTRUMENTATION_FAILED:")
        if not marker:
            _, marker, message = line.partition("INSTRUMENTATION_ABORTED:")
        if marker:
            return message.strip() or "Android could not start instrumentation"
    return None


def _parse(stdout: str, runner: str, clean: Callable[[str], str], *, timed_out: bool,
           output_limited: bool, adb_ok: bool, shell_failure: Optional[str]) -> dict[str, Any]:
    active: dict[tuple[str, str], dict[str, str]] = {}
    cases: list[dict[str, Any]] = []
    comments: list[str] = []
    result: dict[str, str] = {}
    expected = code = None
    crash = diag_stack = ""
    for event, value in _instrumentation_events(stdout):
        if event == "comment":
            if len(comments) < 32:
                comments.append(_limit(clean(value), 1024)[0])
        elif event == "code":
            code = value
        elif event == "result":
            result = value
        elif event == "failed":
            crash = value or "Android could not start instrumentation"
        else:
            status, bundle = value
            count = _integer(bundle.get("numtests", ""))
            if count is not None and count >= 0:
                expected = max(expected or 0, count)
            identity = (bundle.get("class", "").strip(), bundle.get("test", "").strip())
            if status is None:
                crash = "Android reported a malformed test status code"
                continue
            if not all(identity):
                if status < 0:
                    diag_stack = bundle.get("stack", "")
                    crash = (bundle.get("Error") or bundle.get("shortMsg") or bundle.get("longMsg")
                             or diag_stack or "Runner reported an error")
            elif status == 1:
                previous = active.get(identity)
                if previous is not None:
                    cases.append(_case(*identity, None, previous, clean,
                                       issue=("IncompleteTest", "Test restarted without a terminal status")))
                active[identity] = bundle
            elif status <= 0:
                active.pop(identity, None)
                cases.append(_case(*identity, status, bundle, clean))

    crash = crash or result.get("shortMsg") or result.get("longMsg") or result.get("Error") or shell_failure
    diag_stack = result.get("stack") or diag_stack
    error: Optional[tuple[str, str]] = None
    status = "passed"
    if timed_out:
        status, error = "timed_out", ("InstrumentationTimeout", "ADB instrumentation exceeded its deadline")
    elif output_limited:
        status, error = "failed", ("InstrumentationOutputLimit", "Instrumentation output exceeded 2 MiB")
    elif crash or code != -1 or not adb_ok:
        detail = crash or (f"Android returned instrumentation code {code}" if code != -1 and code is not None
                           else "ADB command failed" if not adb_ok else "No terminal instrumentation code was reported")
        status, error = "crashed", ("InstrumentationProcessError", detail)
    elif active or (expected is not None and len(cases) < expected):
        status, error = "failed", ("IncompleteTest", "Instrumentation did not report all test outcomes")
    if error is not None:
        issue = error[0], _limit(clean(error[1]), 8192)[0]
        incomplete = [_case(*identity, None, {}, clean, issue=issue) for identity in active]
        if not incomplete:
            incomplete.append(_case(runner, "instrumentation", None, {}, clean, issue=issue))
        if diag_stack:
            incomplete[0]["stack"] = _limit(clean(diag_stack), 64 * 1024)[0]
        cases.extend(incomplete)

    grouped: dict[str, list[dict[str, Any]]] = {}
    for case in cases:
        grouped.setdefault(case["className"], []).append(case)
    totals: Counter[str] = Counter()
    suites = []
    for name in sorted(grouped):
        tests = sorted(grouped[name], key=lambda case: case["name"])
        counts = Counter(test["status"] for test in tests)
        totals.update(counts)
        suites.append({"name": name, "tests": len(tests), "passed": counts["passed"],
                       "failures": counts["failure"], "errors": counts["error"], "skipped": counts["skipped"],
                       "durationSeconds": sum(test["durationSeconds"] for test in tests), "cases": tests})
    if status == "passed" and (totals["failure"] or totals["error"]):
        status = "failed"
    elapsed = re.search(r"^[ \t]*Time:[ \t]*([0-9.]+)[ \t]*$", result.get("stream", ""), re.M)
    return {
        "ok": status == "passed", "status": status, "instrumentationCode": code, "timedOut": timed_out,
        "exitCode": 0 if status == "passed" else 124 if timed_out else 1,
        "reportedDurationSeconds": _seconds(elapsed[1]) if elapsed else None,
        "summary": {"tests": len(cases), "expectedTests": expected, "passed": totals["passed"],
                    "failures": totals["failure"], "errors": totals["error"], "skipped": totals["skipped"]},
        "suites": suites, "comments": comments,
    }


def _junit(report: Mapping[str, Any]) -> bytes:
    def counts(summary: Mapping[str, Any], seconds: float) -> dict[str, str]:
        return {**{key: str(summary[key]) for key in ("tests", "failures", "errors", "skipped")},
                "time": f"{seconds:.3f}"}

    suites = report["suites"]
    seconds = report["reportedDurationSeconds"]
    if seconds is None:
        seconds = sum(suite["durationSeconds"] for suite in suites)
    root = ET.Element("testsuites", counts(report["summary"], seconds))
    for suite in suites:
        element = ET.SubElement(root, "testsuite", name=_XML_ILLEGAL.sub("", suite["name"]),
                                **counts(suite, suite["durationSeconds"]))
        for case in suite["cases"]:
            testcase = ET.SubElement(element, "testcase", classname=_XML_ILLEGAL.sub("", case["className"]),
                                     name=_XML_ILLEGAL.sub("", case["name"]), time=f"{case['durationSeconds']:.3f}")
            if case["status"] != "passed":
                child = ET.SubElement(testcase, case["status"], type=_XML_ILLEGAL.sub("", case["type"]),
                                      message=_XML_ILLEGAL.sub("", case["message"]))
                if case.get("stack"):
                    child.text = _XML_ILLEGAL.sub("", case["stack"])
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"


def _apkanalyzer() -> Optional[str]:
    binary = which("apkanalyzer")
    if binary:
        return binary
    sdk = android_sdk_dir()
    if sdk is not None:
        tools = sdk / "cmdline-tools"
        for path in (tools / "latest" / "bin" / "apkanalyzer", *sorted(tools.glob("*/bin/apkanalyzer"), reverse=True)):
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
    return None


def _apk_manifest(binary: str, path: Path) -> Optional[ET.Element]:
    output = bytearray()

    def collect(chunk: bytes) -> None:
        if len(output) + len(chunk) > _MAX_INFERENCE:
            raise ValueError("manifest output limit")
        output.extend(chunk)

    timeout = bounded_timeout(15)
    result = run_bounded([binary, "manifest", "print", str(path)], cwd=Path.cwd(),
                         deadline=time.monotonic() + timeout, stdout_consumer=collect)
    if not result.ok or re.search(br"<!DOCTYPE|<!ENTITY", output, re.I):
        return None
    try:
        manifest = ET.fromstring(output)
    except ET.ParseError:
        return None
    return manifest if manifest.tag == "manifest" else None


def _declared_runners(app: Path, test: Path) -> dict[str, str]:
    binary = _apkanalyzer()
    test_manifest = _apk_manifest(binary, test) if binary else None
    if test_manifest is None:
        return {}
    package = _package(test_manifest.get("package"))
    if package is None:
        return {}
    namespace = "{http://schemas.android.com/apk/res/android}"
    entries = {}
    for node in test_manifest.findall("instrumentation"):
        name = node.get(namespace + "name", "")
        target = _package(node.get(namespace + "targetPackage"))
        if name and target is not None:
            # Manifest class names without a dot are relative to the manifest package.
            component = f"{package}/{'.' if '.' not in name else ''}{name}"
            if _component(component):
                entries[component] = target
    if len(entries) > 1:
        app_manifest = _apk_manifest(binary, app)
        if app_manifest is not None:
            target = app_manifest.get("package")
            entries = {component: pkg for component, pkg in entries.items() if pkg == target}
    return entries


def _ok(result: Mapping[str, Any]) -> bool:
    return result.get("ok") is True


class InstrumentationRunner:
    """Restore/setup, run, and report one Android instrumentation invocation."""

    def __init__(self, manager: Any, daemon: Any, snapshot_restore: Optional[Callable[[str], Any]] = None) -> None:
        self.manager = manager
        self.daemon = daemon
        self._snapshot_restore = snapshot_restore

    def _restore(self, snapshot: str) -> None:
        restore = self._snapshot_restore
        if restore is None:
            from .snapshots import SnapshotStore

            restore = SnapshotStore(self.manager).restore
        restored = restore(snapshot)
        if restored is False or (isinstance(restored, Mapping) and not _ok(restored)):
            raise InstrumentationError("snapshot_restore_failed", "could not restore the requested snapshot")

    def _package_query(self, args: list[str]) -> Optional[list[str]]:
        result = self.manager.adb(["shell", "pm", "list", *args], timeout=15, output_limit=_MAX_INFERENCE)
        text, truncated = _limit(_text(result.get("stdout")), _MAX_INFERENCE)
        if not _ok(result) or truncated or result.get("stdoutTruncated"):
            return None
        return text.splitlines()

    def _package_paths(self) -> Optional[dict[str, str]]:
        lines = self._package_query(["packages", "-f", "--user", "0"])
        if lines is None:
            return None
        packages = {}
        for line in lines:
            if line.startswith("package:"):
                apk, sep, name = line.removeprefix("package:").rpartition("=")
                if sep and apk.startswith("/") and _package(name):
                    packages[name] = apk
        return packages

    def _installed_runners(self, package: str) -> dict[str, str]:
        lines = self._package_query(["instrumentation"])
        return {match[1]: match[2] for line in lines or ()
                if (match := _INSTALLED_RUNNER.fullmatch(line.strip())) and (component := _component(match[1]))
                and component[1] == package and _package(match[2])}

    def _install(self, app: Path, test: Path, need_inventory: bool) -> tuple[Optional[dict[str, str]], Optional[str]]:
        staged: list[str] = []
        before = target = None
        try:
            for label, path in (("app", app), ("test", test)):
                if label == "test" and need_inventory:
                    before = self._package_paths()
                remote = f"/data/local/tmp/.apk-upload-{secrets.token_hex(16)}.apk"
                if remote in staged:
                    raise InstrumentationError("apk_staging_collision", "guest staging paths collided")
                staged.append(remote)  # A failed push can leave a partial file.
                if not _ok(self.manager.adb(["push", str(path), remote], timeout=120)):
                    raise InstrumentationError("apk_upload_failed", f"could not upload the {label} APK")
                installed = self.daemon.app_install(remote)
                if not _ok(installed):
                    raise InstrumentationError("apk_install_failed", f"could not install the {label} APK")
                if label == "app":
                    target = _package(installed.get("package"))
        finally:
            if staged:
                try:
                    cleaned = _ok(self.manager.adb(["shell", "rm", "-f", "--", *staged], timeout=15))
                except (OSError, InstanceError, subprocess.SubprocessError):
                    cleaned = False
                if not cleaned and sys.exc_info()[0] is None:
                    raise InstrumentationError("apk_cleanup_failed", "could not remove the staged APKs")
        return before, target

    def _failure_artifacts(self, directory: Path, runner: str, target: Optional[str],
                           clean: Callable[[str], str]) -> dict[str, Any]:
        artifacts: dict[str, Any] = {}
        try:
            data = self.daemon.screenshot()
            if not isinstance(data, bytes) or len(data) > 4 * 1024 * 1024 or not data.startswith(_PNG):
                raise InstrumentationError("screenshot_invalid")
            _atomic_write(directory / "failure.png", data)
            artifacts["failure.png"] = {"ok": True, "bytes": len(data)}
        except (InstanceError, OSError) as exc:
            artifacts["failure.png"] = {"ok": False, "error": getattr(exc, "code", "screenshot_failed")}
        try:
            test_package = runner.split("/", 1)[0]
            packages = sorted({test_package, target or test_package.removesuffix(".test")})
            pid = self.manager.adb(["shell", "pidof", *packages], timeout=5)
            pids = {part for part in _text(pid.get("stdout")).split() if part.isdecimal()} if _ok(pid) else set()
            logs = self.manager.adb(["shell", "logcat", "-d", "-v", "threadtime", "-b", "main", "-b", "system",
                                     "-b", "crash", "-t", "1000", "-s", "'*:V'"],
                                    timeout=15, output_limit=_MAX_LOGCAT)
            if not _ok(logs):
                raise InstrumentationError("logcat_failed")
            # A truncated tail may begin in the middle of a log record.
            text, clipped = _limit(_text(logs.get("stdout")), _MAX_LOGCAT)
            if logs.get("stdoutTruncated"):
                text = text.partition("\n")[2]
            mentions_package = re.compile(r"(?<![\w.])(?:" + "|".join(map(re.escape, packages)) + r")(?![\w.])")
            records = [(match[1], match[2].strip(), line, bool(mentions_package.search(line)))
                       for line in text.splitlines() if (match := _LOG_LINE.match(line))]
            # A finished process may not appear in pidof, and its crash header
            # can precede the line identifying its package.
            pids.update(process for process, tag, _, related in records if related and tag == "AndroidRuntime")
            selected = [line for process, tag, line, related in records if process in pids or related or tag in _LOG_TAGS]
            log_text, redacted_clipped = _limit(clean("\n".join(selected) + "\n") if selected else "", _MAX_LOGCAT)
            log_data = log_text.encode("utf-8", errors="replace")
            _atomic_write(directory / "logcat.txt", log_data)
            artifacts["logcat.txt"] = {"ok": True, "bytes": len(log_data),
                                        "truncated": bool(clipped or redacted_clipped or logs.get("stdoutTruncated"))}
        except (InstanceError, OSError, subprocess.SubprocessError) as exc:
            artifacts["logcat.txt"] = {"ok": False, "error": getattr(exc, "code", "logcat_failed")}
        return artifacts

    def run(self, app_apk: Union[str, Path], test_apk: Union[str, Path], runner: Optional[str] = None,
            args: Optional[Union[Mapping[str, str], Sequence[str]]] = None, snapshot: Optional[str] = None,
            junit_out: Optional[Union[str, Path]] = None, artifacts_dir: Optional[Union[str, Path]] = None,
            timeout_seconds: int = 600) -> dict[str, Any]:
        """Return test outcomes; invalid input, setup, and JUnit I/O failures raise InstanceError."""
        app, app_stat = _apk(app_apk, "app_apk")
        test, test_stat = _apk(test_apk, "test_apk")
        if os.path.samestat(app_stat, test_stat):
            raise InstrumentationError("apk_paths_identical", "app_apk and test_apk must differ")
        if runner is not None and _component(runner) is None:
            raise InstrumentationError("invalid_runner", "runner must be an Android package/class component")
        pairs = _arg_pairs(args)
        extras = _shell_args(pairs)
        if snapshot is not None and (not isinstance(snapshot, str) or not _SNAPSHOT.fullmatch(snapshot)):
            raise InstrumentationError("invalid_snapshot_name", "invalid snapshot name")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
            raise InstrumentationError("invalid_timeout", "timeout_seconds must be an integer from 1 to 3600")
        junit = _path(junit_out) if junit_out is not None else None
        artifacts = _path(artifacts_dir) if artifacts_dir is not None else None
        outputs = [junit] if junit is not None else []
        if artifacts is not None:
            outputs.extend((artifacts / "failure.png", artifacts / "logcat.txt"))
        _validate_outputs(outputs, (app_stat, test_stat))

        if snapshot is not None:
            self._restore(snapshot)
        candidates = _declared_runners(app, test) if runner is None else {}
        before, target = self._install(app, test, need_inventory=runner is None and not candidates)
        if runner is None:
            if not candidates and before is not None:
                # A replacement APK receives a new code path even if its
                # instrumentation registrations are unchanged.
                installed = self._package_paths() or {}
                changed = [name for name, apk in installed.items() if before.get(name) != apk]
                if len(changed) > 1:
                    raise InstrumentationError("runner_ambiguous", "multiple packages changed; specify --runner")
                if changed:
                    candidates = self._installed_runners(changed[0])
            if len(candidates) != 1:
                code = "runner_ambiguous" if candidates else "runner_not_found"
                raise InstrumentationError(code, "could not identify a unique instrumentation runner; specify --runner")
            runner, target = next(iter(candidates.items()))

        command = ["shell", "am", "instrument", "-w", "-r", *extras, shlex.quote(runner)]
        clean = _redactor(pairs)
        started = time.monotonic()
        try:
            result = self.manager.adb(command, timeout=timeout_seconds, output_limit=_MAX_OUTPUT)
        except subprocess.TimeoutExpired as exc:
            result = {"ok": False, "timedOut": True, "stdout": exc.stdout, "stderr": exc.stderr}
        except TimeoutError:
            result = {"ok": False, "timedOut": True}
        duration_ms = round((time.monotonic() - started) * 1000)
        capture_truncated = bool(result.get("stdoutTruncated"))
        # The capture keeps the tail, which may start inside a private-key or
        # credential value. Never replay an output fragment of unknown origin.
        stdout, truncated = _limit(_text(result.get("stdout")), _MAX_OUTPUT) if not capture_truncated else ("", True)
        stderr, stderr_truncated = (_limit(_text(result.get("stderr")), 64 * 1024)
                                    if not result.get("stderrTruncated") else ("", True))
        error_text = _text(result.get("error"))
        adb_code = result.get("returncode")
        timed_out = bool(result.get("timedOut") or result.get("state") == "timed_out"
                         or result.get("errorCode") == "process_timeout"
                         or re.match(r"(?:process_)?(?:timed[ _]out|timeout)\b|.*\btimed out after\b", error_text, re.I))
        shell_failure = _failure_line(stderr) if not _ok(result) else None
        report = _parse(stdout, runner, clean, timed_out=timed_out, output_limited=truncated,
                        adb_ok=_ok(result), shell_failure=shell_failure)
        report.update(schema=INSTRUMENTATION_SCHEMA, runner=runner, snapshot=snapshot, durationMs=duration_ms,
                      adbReturnCode=adb_code if type(adb_code) is int else None)
        raw, clipped = _limit(clean(stdout + ("\n" + stderr if stderr else "")), _MAX_OUTPUT)
        report.update(rawOutput=raw, rawOutputTruncated=clipped or truncated or stderr_truncated)
        if artifacts is not None and not report["ok"]:
            report["artifacts"] = self._failure_artifacts(artifacts, runner, target, clean)
        if junit is not None:
            _atomic_write(junit, _junit(report))
            report["junitWritten"] = True
        return report
