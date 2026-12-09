#!/usr/bin/env python3
"""Exercise capture-session autofocus, AE/AWB locks, and stream cancellation."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    compiler = shutil.which("c++")
    if not compiler:
        raise RuntimeError("host_compiler_unavailable")
    with tempfile.TemporaryDirectory(prefix="xenoid-camera-controls-") as directory:
        work = Path(directory)
        source = work / "probe.cpp"
        source.write_text(r'''
#include <cassert>
#include "camera_autofocus.h"
#include "camera_gain_locks.h"
#include "camera_request_cancellation.h"
#include "camera_types.h"
using namespace camera_provider;
int main() {
    CameraAutofocus focus;
    for (unsigned mode : {1U, 2U, 3U, 4U}) {
        focus.reset();
        auto first = focus.advance(false, 1, mode, 1);
        assert(first.state == 3 && first.lensState == 1 && first.distance == 1.2f);
        assert(focus.advance(false, 1, mode, 0).state == 3);
        assert(focus.advance(false, 1, mode, 0).state == 3);
        auto locked = focus.advance(false, 1, mode, 0);
        assert(locked.state == 4 && locked.lensState == 0);
        assert(focus.advance(false, 1, mode, 0).state == 4);
        assert(focus.advance(false, 1, mode, 2).state == 0);
        assert(focus.advance(false, 1, mode, 0).state == (mode >= 3 ? 2 : 0));
    }
    focus.reset();
    assert(focus.advance(false, 1, 4, 0).state == 2);
    assert(focus.advance(false, 1, 4, 1).state == 3);
    assert(focus.advance(false, 1, 1, 0).state == 0); // Mode switch cancels scan.
    assert(focus.advance(false, 1, 1, 1).state == 3);
    assert(focus.advance(false, 1, 1, 2).state == 0); // Cancel mid-scan.
    assert(focus.advance(false, 0, 4, 1).state == 0); // Control off.
    auto fixed = focus.advance(true, 1, 0, 1);
    assert(fixed.state == 0 && fixed.distance == 0 && fixed.lensState == 0);
    focus.reset();
    assert(focus.advance(false, 1, 1, 0).state == 0);

    CameraGainLocks locks;
    auto initial = locks.apply({4100, 4098, 4090}, false, false);
    assert(initial.exposure == 4100 && initial.red == 4098 && initial.blue == 4090);
    auto frozen = locks.apply({4090, 4091, 4092}, true, true);
    assert(frozen.exposure == 4100 && frozen.red == 4098 && frozen.blue == 4090);
    auto exposure = locks.apply({4085, 4080, 4081}, false, true);
    assert(exposure.exposure == 4085 && exposure.red == 4098 && exposure.blue == 4090);
    auto balance = locks.apply({4070, 4092, 4093}, true, false);
    assert(balance.exposure == 4085 && balance.red == 4092 && balance.blue == 4093);
    locks.reset();
    auto reset = locks.apply({4096, 4096, 4096}, true, true);
    assert(reset.exposure == 4096 && reset.red == 4096 && reset.blue == 4096);

    struct Output {
        StreamDescriptor stream;
        bool cancelled = false;
    };
    const std::array<Output, 2> outputs{{{StreamDescriptor{7}}, {StreamDescriptor{11}}}};
    CameraRequestCancellation rejected;
    auto invalid = outputs;
    rejected.cancelRequest();
    rejected.flushStreams(invalid, {7});
    assert(rejected.cancelsRequest(invalid));

    CameraRequestCancellation next;
    auto valid = outputs;
    assert(!next.cancelsRequest(valid));
    next.flushStreams(valid, {7});
    assert(!next.cancelsRequest(valid));
    assert(valid[0].cancelled && !valid[1].cancelled);
    next.flushStreams(valid, {11});
    assert(next.cancelsRequest(valid));
}
''', encoding="ascii")
        binary = work / "probe"
        subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-include", "initializer_list", "-I", str(ROOT / "native/xenoid-camerahal"),
                        str(source), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True, timeout=5)
    print(json.dumps({"ok": True, "autofocusTransitions": True, "gainLockTransitions": True,
                      "requestCancellation": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
