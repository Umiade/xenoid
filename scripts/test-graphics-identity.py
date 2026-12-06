#!/usr/bin/env python3
"""Exercise direct and dynamic graphics calls against separate host driver DSOs."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "graphics-contract"


def main() -> int:
    compiler = shutil.which("cc")
    if not compiler:
        raise RuntimeError("host_c_compiler_unavailable")
    prebuilt = Path(subprocess.check_output(
        ["bash", "-c", 'source scripts/android-sdk-root.sh && '
         'xenoid_ndk_prebuilt "$(xenoid_ndk_require "$(xenoid_android_sdk_root)")"'],
        cwd=ROOT, text=True, timeout=5,
    ).strip())
    headers = prebuilt / "sysroot" / "usr" / "include"
    macos = sys.platform == "darwin"
    with tempfile.TemporaryDirectory(prefix="xenoid-graphics-contract-") as temporary:
        work = Path(temporary)
        for directory in ("EGL", "GLES3", "KHR", "vulkan", "vk_video"):
            (work / directory).symlink_to(headers / directory, target_is_directory=True)
        base = [compiler, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-DUSE_OZONE", "-I", str(work)]
        shared = ["-dynamiclib"] if macos else ["-shared", "-fPIC"]
        public = work / "libxenoid-test-graphics-driver.so"
        private = work / "libprivate-graphics-driver.so"
        probe = work / "graphics-probe"
        private_source = work / "private.c"
        private_source.write_text(
            '#include <GLES3/gl32.h>\n'
            'const GLubyte *glGetString(GLenum name) { '
            '(void)name; return (const GLubyte *)"Private driver"; }\n', encoding="ascii",
        )
        for source, library in ((FIXTURE / "driver.c", public), (private_source, private)):
            subprocess.run([*base, *shared, str(source), "-o", str(library)], check=True, timeout=10)
        subprocess.run([
            *base, "-DXENOID_GRAPHICS_TEST", "-Dgetuid=xenoid_graphics_test_uid",
            str(ROOT / "native/xenoid-zygote/xenoid_gles_vk.c"), str(FIXTURE / "probe.c"),
            str(public), "-pthread", *([] if macos else ["-ldl"]), "-o", str(probe),
        ], check=True, timeout=10)
        subprocess.run([str(probe), str(public), str(private)], check=True, timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
