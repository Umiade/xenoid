#!/usr/bin/env python3
"""Run the virtual fingerprint session protocol on the host."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

PROBE = r'''
#include <cassert>
#include "fingerprint_session.h"

using namespace fingerprint;
using Time = SessionProtocol::Time;
using namespace std::chrono_literals;

constexpr Caller kFramework{1000, 44};
constexpr Caller kOtherSystemProcess{1000, 45};
constexpr Caller kApp{10001, 12};
constexpr Time kNow{};
int64_t nextChallenge = 1;
unsigned forcedCollisions = 0;
bool entropyAvailable = true;

bool challengeSource(int64_t* value) {
    if (!entropyAvailable) return false;
    if (forcedCollisions != 0) {
        --forcedCollisions;
        *value = forcedCollisions == 0 ? 1 : 0;
    } else {
        *value = nextChallenge++;
    }
    return true;
}

SessionProtocol::Reply expectReply(SessionProtocol& protocol, Response response, Time at = kNow) {
    auto reply = protocol.takeReply(at);
    assert(reply && reply->response == response);
    assert(!protocol.takeReply(at));
    return *reply;
}

uint64_t open(SessionProtocol& protocol, int32_t user, Caller owner = kFramework) {
    uint64_t id;
    assert(protocol.open(owner, 0, user, &id) == Status::Ok);
    return id;
}

void testSessionLifecycle() {
    SessionProtocol protocol(challengeSource);
    uint64_t id = 0;
    assert(protocol.open(kApp, 0, 0, &id) == Status::Denied);
    assert(protocol.open({0, 1}, 0, 0, &id) == Status::Denied);
    assert(protocol.open({1000, 0}, 0, 0, &id) == Status::Denied);
    assert(protocol.open(kFramework, 1, 0, &id) == Status::InvalidArgument);
    assert(protocol.open(kFramework, 0, -1, &id) == Status::InvalidArgument);
    id = open(protocol, 0);
    uint64_t second = 0;
    assert(protocol.open(kFramework, 0, 10, &second) == Status::InvalidState);
    assert(protocol.submit(kApp, id, Request::Enumerate, kNow).status == Status::Denied);
    assert(protocol.submit(kOtherSystemProcess, id, Request::Close, kNow).status == Status::Denied);
    assert(!protocol.takeReply(kNow));
    assert(protocol.submit(kFramework, id, Request::Enumerate, kNow).status == Status::Ok);
    expectReply(protocol, Response::Enumerated);
    assert(protocol.submit(kFramework, id, Request::GetAuthenticatorId, kNow).status == Status::Ok);
    assert(expectReply(protocol, Response::AuthenticatorId).value == 0);
    assert(protocol.submit(kFramework, id, Request::InvalidateAuthenticatorId, kNow).status == Status::Ok);
    assert(expectReply(protocol, Response::AuthenticatorIdInvalidated).value == 0);

    assert(protocol.submit(kFramework, id, Request::Close, kNow).status == Status::Ok);
    assert(protocol.submit(kFramework, id, Request::Close, kNow).status == Status::InvalidState);
    assert(protocol.open(kFramework, 0, 10, &second) == Status::InvalidState);
    expectReply(protocol, Response::Closed);
    assert(protocol.submit(kFramework, id, Request::Close, kNow).status == Status::InvalidState);
    second = open(protocol, 10, kOtherSystemProcess);
    assert(second != id);
    protocol.disconnect(id); // An old callback death must not remove the new session.
    assert(protocol.submit(kFramework, id, Request::Enumerate, kNow).status == Status::InvalidState);
    assert(protocol.submit(kOtherSystemProcess, second, Request::Enumerate, kNow).status == Status::Ok);
    expectReply(protocol, Response::Enumerated);
    assert(protocol.submit(kOtherSystemProcess, second, Request::GetAuthenticatorId, kNow).status == Status::Ok);
    assert(expectReply(protocol, Response::AuthenticatorId).value == 0);
    auto auth = protocol.submit(kOtherSystemProcess, second, Request::Authenticate, kNow);
    assert(auth.status == Status::Ok && auth.cancellationId != 0);
    protocol.disconnect(second);
    assert(!protocol.takeReply(kNow + SessionProtocol::kAuthWait));
    assert(open(protocol, 0) != second);
}

void testChallenges() {
    nextChallenge = 1;
    SessionProtocol protocol(challengeSource);
    auto id = open(protocol, 0);
    auto generate = [&](Time now) {
        assert(protocol.submit(kFramework, id, Request::GenerateChallenge, now).status == Status::Ok);
        return expectReply(protocol, Response::ChallengeGenerated, now).value;
    };
    auto revoke = [&](int64_t challenge) {
        assert(protocol.submit(kFramework, id, Request::RevokeChallenge, kNow, challenge).status == Status::Ok);
        assert(expectReply(protocol, Response::ChallengeRevoked).value == challenge);
    };

    auto first = generate(kNow);
    assert(first == 1);
    forcedCollisions = 2; // Zero and an in-use challenge both need fresh entropy.
    assert(generate(kNow) == 2);
    for (size_t i = 2; i < SessionProtocol::kMaxChallenges; ++i) generate(kNow);
    revoke(-1); // An unknown challenge must not clear any live challenge.
    assert(protocol.submit(kFramework, id, Request::GenerateChallenge, kNow).status == Status::ChallengeUnavailable);
    assert(!protocol.takeReply(kNow));
    revoke(first);
    generate(kNow);
    revoke(first); // Repeated revoke must not free an unrelated challenge.
    assert(protocol.submit(kFramework, id, Request::GenerateChallenge, kNow).status == Status::ChallengeUnavailable);
    auto later = kNow + SessionProtocol::kChallengeLifetime;
    generate(later); // Expired entries no longer occupy slots.
    entropyAvailable = false;
    assert(protocol.submit(kFramework, id, Request::GenerateChallenge, later).status == Status::ChallengeUnavailable);
    assert(!protocol.takeReply(later));
    entropyAvailable = true;

    for (size_t i = 1; i < SessionProtocol::kMaxChallenges; ++i) generate(later);
    assert(protocol.submit(kFramework, id, Request::Close, later).status == Status::Ok);
    expectReply(protocol, Response::Closed, later);
    id = open(protocol, 10);
    // Passing the old challenge to a different user's session still yields the
    // required absent-challenge acknowledgment; it has no other side effect.
    assert(protocol.submit(kFramework, id, Request::RevokeChallenge, later, first).status == Status::Ok);
    assert(expectReply(protocol, Response::ChallengeRevoked, later).value == first);
    for (size_t i = 0; i < SessionProtocol::kMaxChallenges; ++i) generate(later);
}

void testAcquisitionAndCancel() {
    SessionProtocol protocol(challengeSource);
    const auto id = open(protocol, 0);
    auto auth = protocol.submit(kFramework, id, Request::Authenticate, kNow);
    assert(auth.status == Status::Ok && auth.cancellationId != 0);
    assert(!protocol.takeReply(kNow));
    assert(protocol.submit(kFramework, id, Request::Enumerate, kNow).status == Status::InvalidState);
    assert(protocol.submit(kFramework, id, Request::Close, kNow).status == Status::InvalidState);
    assert(protocol.submit(kFramework, id, Request::ExternalEvent, kNow).status == Status::Unsupported);
    assert(protocol.cancel(kApp.uid, auth.cancellationId, kNow) == Status::Denied);
    assert(protocol.cancel(kFramework.uid, auth.cancellationId + 1, kNow) == Status::Ok);
    assert(!protocol.takeReply(kNow));
    assert(protocol.cancel(kFramework.uid, auth.cancellationId, kNow) == Status::Ok);
    assert(protocol.cancel(kFramework.uid, auth.cancellationId, kNow) == Status::Ok);
    assert(protocol.submit(kFramework, id, Request::Close, kNow).status == Status::InvalidState);
    expectReply(protocol, Response::Canceled);

    assert(protocol.submit(kFramework, id, Request::GenerateChallenge, kNow).status == Status::Ok);
    auto nonce = expectReply(protocol, Response::ChallengeGenerated).value;
    // No HAT, even with the right challenge, can grant enrollment or reset.
    auto enroll = protocol.submit(kFramework, id, Request::Enroll, kNow, nonce);
    assert(enroll.status == Status::Ok && enroll.cancellationId != 0);
    expectReply(protocol, Response::UnableToProcess);
    assert(protocol.cancel(kFramework.uid, enroll.cancellationId, kNow) == Status::Ok);
    assert(!protocol.takeReply(kNow));
    assert(protocol.submit(kFramework, id, Request::ResetLockout, kNow).status == Status::Ok);
    expectReply(protocol, Response::UnableToProcess);
    assert(protocol.submit(kFramework, id, Request::DetectInteraction, kNow).status == Status::Ok);
    expectReply(protocol, Response::UnableToProcess);
    assert(protocol.submit(kFramework, id, Request::Enumerate, kNow).status == Status::Ok);
    expectReply(protocol, Response::Enumerated);
    assert(protocol.submit(kFramework, id, Request::GetAuthenticatorId, kNow).status == Status::Ok);
    assert(expectReply(protocol, Response::AuthenticatorId).value == 0);
    assert(protocol.submit(kFramework, id, Request::Close, kNow).status == Status::Ok);
    expectReply(protocol, Response::Closed);

    const auto second = open(protocol, 10);
    auto newAuth = protocol.submit(kFramework, second, Request::Authenticate, kNow);
    assert(newAuth.status == Status::Ok && newAuth.cancellationId != auth.cancellationId);
    assert(protocol.cancel(kFramework.uid, auth.cancellationId, kNow) == Status::Ok);
    assert(!protocol.takeReply(kNow));
    auto deadline = kNow + SessionProtocol::kAuthWait;
    assert(protocol.cancel(kFramework.uid, newAuth.cancellationId, deadline) == Status::Ok);
    expectReply(protocol, Response::UnableToProcess, deadline);
    assert(protocol.submit(kFramework, second, Request::Close, deadline).status == Status::Ok);
    expectReply(protocol, Response::Closed, deadline);
}

int main() {
    testSessionLifecycle();
    testChallenges();
    testAcquisitionAndCancel();
}
'''


def main() -> int:
    compiler = shutil.which("c++")
    if not compiler:
        raise RuntimeError("host_compiler_unavailable")
    with tempfile.TemporaryDirectory(prefix="xenoid-fingerprint-contract-") as directory:
        work = Path(directory)
        source = work / "probe.cpp"
        source.write_text(PROBE, encoding="ascii")
        binary = work / "probe"
        subprocess.run([compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-I", str(ROOT / "native/xenoid-biometricshal"), str(source), "-o", str(binary)],
                       check=True, timeout=15)
        subprocess.run([str(binary)], check=True, timeout=5)
    print(json.dumps({"ok": True, "sessionLifecycle": True, "challengeIsolation": True,
                      "acquisitionRejectionAndCancellation": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
