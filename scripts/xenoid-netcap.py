#!/usr/bin/env python3
"""Host-side zero-footprint network shaping (tc netem) and PCAP capture helper.

Runs exclusively on the Docker engine host against the instance's host-side veth
(`xph<resource_tag>`). Because all qdisc shaping and packet capture execute
outside the Android container network namespace, zero capture sockets, files,
processes, or qdisc artifacts are ever visible inside Android.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_NET = "dev.xenoid.network-shaping/v1"
SCHEMA_CAP = "dev.xenoid.capture/v1"
PCAP_ROOT = Path("/var/run/xenoid/pcap")
_TAG_RE = re.compile(r"^[0-9a-f]{12}$")
_IFACE_RE = re.compile(r"^xph[0-9a-f]{12}$")
_BPF_FORBIDDEN = re.compile(r"[;&|`$<>\\!\n\r\x00]")

NETWORK_PROFILES: dict[str, dict[str, Any]] = {
    "normal": {"delayMs": 0, "jitterMs": 0, "lossPct": 0.0, "rateKbps": 0, "offline": False},
    "5g": {"delayMs": 12, "jitterMs": 3, "lossPct": 0.1, "rateKbps": 150000, "offline": False},
    "lte": {"delayMs": 38, "jitterMs": 8, "lossPct": 0.2, "rateKbps": 45000, "offline": False},
    "lte-poor": {"delayMs": 120, "jitterMs": 35, "lossPct": 2.5, "rateKbps": 4000, "offline": False},
    "3g": {"delayMs": 180, "jitterMs": 45, "lossPct": 1.5, "rateKbps": 1600, "offline": False},
    "lossy": {"delayMs": 60, "jitterMs": 20, "lossPct": 10.0, "rateKbps": 10000, "offline": False},
    "offline": {"delayMs": 0, "jitterMs": 0, "lossPct": 100.0, "rateKbps": 0, "offline": True},
}


def validate_tag(tag: str) -> str:
    if not isinstance(tag, str) or _TAG_RE.fullmatch(tag) is None:
        raise ValueError("capture_tag_invalid")
    return tag


def host_veth_for_tag(tag: str) -> str:
    iface = f"xph{validate_tag(tag)}"
    if _IFACE_RE.fullmatch(iface) is None:
        raise ValueError("capture_interface_invalid")
    return iface


def validate_bpf_filter(bpf: str) -> str:
    if not isinstance(bpf, str) or len(bpf) > 256 or _BPF_FORBIDDEN.search(bpf) is not None:
        raise ValueError("capture_bpf_invalid")
    return bpf.strip()


def validate_network_profile(
    name: str,
    *,
    delay_ms: int = 0,
    jitter_ms: int = 0,
    loss_pct: float = 0.0,
    rate_kbps: int = 0,
) -> dict[str, Any]:
    if name in NETWORK_PROFILES:
        return {"name": name, **NETWORK_PROFILES[name]}
    if name != "custom":
        raise ValueError("network_profile_invalid")
    for label, value, low, high in (
        ("delayMs", delay_ms, 0, 10000),
        ("jitterMs", jitter_ms, 0, 5000),
        ("rateKbps", rate_kbps, 0, 10_000_000),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(f"network_profile_{label}_invalid")
    if (
        isinstance(loss_pct, bool)
        or not isinstance(loss_pct, (int, float))
        or not 0.0 <= float(loss_pct) <= 100.0
    ):
        raise ValueError("network_profile_lossPct_invalid")
    return {
        "name": "custom",
        "delayMs": int(delay_ms),
        "jitterMs": int(jitter_ms),
        "lossPct": round(float(loss_pct), 3),
        "rateKbps": int(rate_kbps),
        "offline": float(loss_pct) >= 100.0,
    }


def build_tc_commands(iface: str, profile: dict[str, Any]) -> list[list[str]]:
    if _IFACE_RE.fullmatch(iface) is None:
        raise ValueError("capture_interface_invalid")
    if profile["name"] == "normal" and not profile.get("offline"):
        return [["tc", "qdisc", "del", "dev", iface, "root"]]
    cmd = ["tc", "qdisc", "replace", "dev", iface, "root", "netem"]
    if profile.get("offline"):
        cmd.extend(["loss", "100%"])
        return [cmd]
    delay = int(profile.get("delayMs", 0))
    jitter = int(profile.get("jitterMs", 0))
    loss = float(profile.get("lossPct", 0.0))
    rate = int(profile.get("rateKbps", 0))
    if delay > 0:
        cmd.extend(["delay", f"{delay}ms"])
        if jitter > 0:
            cmd.append(f"{jitter}ms")
    if loss > 0.0:
        cmd.extend(["loss", f"{loss:g}%"])
    if rate > 0:
        cmd.extend(["rate", f"{rate}kbit"])
    if len(cmd) == 7:
        return [["tc", "qdisc", "del", "dev", iface, "root"]]
    return [cmd]


def _ensure_pcap_root() -> None:
    PCAP_ROOT.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    PCAP_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(PCAP_ROOT, 0o700)


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    cmdline = Path(f"/proc/{pid}/cmdline")
    try:
        raw = cmdline.read_bytes()
    except OSError:
        return False
    return b"tcpdump" in raw


def _meta_path(tag: str) -> Path:
    return PCAP_ROOT / f"{validate_tag(tag)}.json"


def _pcap_path(tag: str) -> Path:
    return PCAP_ROOT / f"{validate_tag(tag)}.pcap"


def _read_meta(tag: str) -> dict[str, Any] | None:
    path = _meta_path(tag)
    if not path.is_file() or path.is_symlink():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def cmd_shape_apply(args: argparse.Namespace) -> int:
    iface = host_veth_for_tag(args.tag)
    profile = validate_network_profile(
        args.profile,
        delay_ms=args.delay_ms,
        jitter_ms=args.jitter_ms,
        loss_pct=args.loss_pct,
        rate_kbps=args.rate_kbps,
    )
    commands = build_tc_commands(iface, profile)
    for command in commands:
        proc = subprocess.run(command, capture_output=True, text=True, check=False)
        if proc.returncode != 0 and not (
            command[:3] == ["tc", "qdisc", "del"]
            and ("No such file or directory" in proc.stderr or "Cannot delete qdisc" in proc.stderr)
        ):
            print(json.dumps({
                "ok": False, "schema": SCHEMA_NET, "interface": iface,
                "error": "tc_qdisc_failed", "detail": (proc.stderr or proc.stdout).strip()[:200],
            }))
            return 1
    print(json.dumps({"ok": True, "schema": SCHEMA_NET, "interface": iface, "profile": profile}, sort_keys=True))
    return 0


def cmd_capture_start(args: argparse.Namespace) -> int:
    tag = validate_tag(args.tag)
    iface = host_veth_for_tag(tag)
    bpf = validate_bpf_filter(args.bpf or "")
    max_mb = int(args.max_mb)
    if not 1 <= max_mb <= 512:
        raise ValueError("capture_max_mb_invalid")
    _ensure_pcap_root()
    existing = _read_meta(tag)
    if existing and _pid_alive(int(existing.get("pid", 0))):
        print(json.dumps({"ok": False, "schema": SCHEMA_CAP, "error": "capture_already_running", "pid": existing["pid"]}))
        return 1
    pcap = _pcap_path(tag)
    if pcap.exists() or pcap.is_symlink():
        pcap.unlink()
    cmd = ["tcpdump", "-U", "-n", "-i", iface, "-s", "0", "-C", str(max_mb), "-W", "1", "-w", str(pcap)]
    if bpf:
        cmd.extend(bpf.split())
    log = PCAP_ROOT / f"{tag}.stderr"
    with open(log, "wb") as err_stream:
        os.chmod(log, 0o600)
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=err_stream, start_new_session=True)
    time.sleep(0.25)
    if proc.poll() is not None:
        detail = log.read_text(encoding="utf-8", errors="replace").strip()[:240]
        print(json.dumps({"ok": False, "schema": SCHEMA_CAP, "error": "capture_start_failed", "detail": detail}))
        return 1
    meta = {
        "schema": SCHEMA_CAP,
        "tag": tag,
        "interface": iface,
        "pid": proc.pid,
        "bpf": bpf,
        "maxMb": max_mb,
        "startedAt": int(time.time()),
        "pcap": str(pcap),
    }
    meta_file = _meta_path(tag)
    meta_file.write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
    os.chmod(meta_file, 0o600)
    print(json.dumps({"ok": True, **meta}, sort_keys=True))
    return 0


def cmd_capture_status(args: argparse.Namespace) -> int:
    tag = validate_tag(args.tag)
    meta = _read_meta(tag)
    pcap = _pcap_path(tag)
    running = bool(meta and _pid_alive(int(meta.get("pid", 0))))
    size = pcap.stat().st_size if pcap.is_file() and not pcap.is_symlink() else 0
    print(json.dumps({
        "ok": True,
        "schema": SCHEMA_CAP,
        "tag": tag,
        "interface": host_veth_for_tag(tag),
        "running": running,
        "pid": int(meta["pid"]) if running and meta else None,
        "bpf": meta.get("bpf", "") if meta else "",
        "bytes": size,
    }, sort_keys=True))
    return 0


def cmd_capture_stop(args: argparse.Namespace) -> int:
    tag = validate_tag(args.tag)
    meta = _read_meta(tag)
    pid = int(meta.get("pid", 0)) if meta else 0
    if pid > 1 and _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and _pid_alive(pid):
            time.sleep(0.05)
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    pcap = _pcap_path(tag)
    meta_file = _meta_path(tag)
    log_file = PCAP_ROOT / f"{tag}.stderr"
    if args.stream_stdout:
        if not pcap.is_file() or pcap.is_symlink():
            sys.stderr.write("capture_file_missing\n")
            return 1
        with open(pcap, "rb") as stream:
            while True:
                chunk = stream.read(262144)
                if not chunk:
                    break
                sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
    size = pcap.stat().st_size if pcap.is_file() and not pcap.is_symlink() else 0
    if args.purge:
        for path in (pcap, meta_file, log_file):
            try:
                if path.exists() or path.is_symlink():
                    path.unlink()
            except OSError:
                pass
    if not args.stream_stdout:
        print(json.dumps({
            "ok": True,
            "schema": SCHEMA_CAP,
            "tag": tag,
            "stopped": True,
            "bytes": size,
            "purged": bool(args.purge),
        }, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xenoid-netcap")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sh = sub.add_parser("shape")
    sh.add_argument("--tag", required=True)
    sh.add_argument("--profile", required=True)
    sh.add_argument("--delay-ms", type=int, default=0)
    sh.add_argument("--jitter-ms", type=int, default=0)
    sh.add_argument("--loss-pct", type=float, default=0.0)
    sh.add_argument("--rate-kbps", type=int, default=0)
    sh.set_defaults(func=cmd_shape_apply)

    st = sub.add_parser("capture-start")
    st.add_argument("--tag", required=True)
    st.add_argument("--max-mb", type=int, default=64)
    st.add_argument("--bpf", default="")
    st.set_defaults(func=cmd_capture_start)

    cs = sub.add_parser("capture-status")
    cs.add_argument("--tag", required=True)
    cs.set_defaults(func=cmd_capture_status)

    cp = sub.add_parser("capture-stop")
    cp.add_argument("--tag", required=True)
    cp.add_argument("--stream-stdout", action="store_true")
    cp.add_argument("--purge", action="store_true")
    cp.set_defaults(func=cmd_capture_stop)
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        return args.func(args)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
