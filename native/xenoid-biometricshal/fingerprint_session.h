// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>

namespace fingerprint {

inline constexpr uint32_t kSystemUid = 1000; // Android AID_SYSTEM
inline constexpr int32_t kSensorId = 0;

struct Caller {
    uint32_t uid;
    int32_t pid;

    bool isSystem() const { return uid == kSystemUid; }
};

enum class Status { Ok, Denied, InvalidArgument, InvalidState, Unsupported, ChallengeUnavailable };
enum class Request {
    GenerateChallenge, RevokeChallenge, Enroll, Authenticate, DetectInteraction,
    Enumerate, Remove, GetAuthenticatorId, InvalidateAuthenticatorId, ResetLockout,
    Close, ExternalEvent,
};
enum class Response {
    ChallengeGenerated, ChallengeRevoked, Enumerated, Removed, AuthenticatorId,
    AuthenticatorIdInvalidated, UnableToProcess, Canceled, Closed,
};

struct Admission {
    Status status;
    uint64_t cancellationId = 0;
};

// Thread-compatible: serialize access at the Binder adapter. The single pending
// response reserves the session until the callback worker takes that response.
class SessionProtocol {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;
    using RandomChallenge = bool (*)(int64_t*);
    static constexpr auto kChallengeLifetime = std::chrono::minutes(5);
    static constexpr size_t kMaxChallenges = 128;
    static constexpr auto kAuthWait = std::chrono::milliseconds(250);

    struct Reply {
        Response response;
        int64_t value;
        Time due;
        uint64_t cancellationId = 0;
    };

    explicit SessionProtocol(RandomChallenge randomChallenge) : randomChallenge_(randomChallenge) {}

    Status open(Caller caller, int32_t sensorId, int32_t userId, uint64_t* id) {
        if (!caller.isSystem() || caller.pid <= 0) return Status::Denied;
        if (sensorId != kSensorId || userId < 0) return Status::InvalidArgument;
        if (active_ != 0) return Status::InvalidState;
        ownerPid_ = caller.pid;
        active_ = ++serial_;
        *id = active_;
        return Status::Ok;
    }

    Admission submit(Caller caller, uint64_t session, Request request, Time now, int64_t value = 0) {
        if (!caller.isSystem()) return {Status::Denied};
        if (active_ == 0 || session != active_) return {Status::InvalidState};
        if (caller.pid != ownerPid_) return {Status::Denied};
        if (pending_ && request != Request::ExternalEvent) return {Status::InvalidState};

        switch (request) {
            case Request::GenerateChallenge:
                return generateChallenge(now);
            case Request::RevokeChallenge:
                challenges_.erase(value);
                // AIDL requires this acknowledgment even for an absent challenge.
                return reply(Response::ChallengeRevoked, now, value);
            case Request::Authenticate:
                // Briefly allow the framework to cancel an outstanding attempt.
                // There is no capture or matching path; it always ends in error.
                return acquisitionError(now + kAuthWait);
            case Request::Enroll:
            case Request::DetectInteraction:
                // There is neither a trusted HAT verifier nor a fingerprint
                // imager. No token or touch can authorize enrollment/detection.
                return acquisitionError(now);
            case Request::ResetLockout:
                // Never acknowledge a reset without verifying the HAT.
                return reply(Response::UnableToProcess, now);
            case Request::Enumerate:
                return reply(Response::Enumerated, now);
            case Request::Remove:
                // The removal callback lists actual removals (none), not the
                // requested IDs. onError is not a removal callback.
                return reply(Response::Removed, now);
            case Request::GetAuthenticatorId:
                return reply(Response::AuthenticatorId, now);
            case Request::InvalidateAuthenticatorId:
                // AIDL requires acknowledgment with the unchanged ID for non-strong sensors.
                return reply(Response::AuthenticatorIdInvalidated, now);
            case Request::Close:
                return reply(Response::Closed, now);
            case Request::ExternalEvent:
                return {Status::Unsupported};
        }
        return {Status::Unsupported};
    }

    // ICancellationSignal.cancel is oneway: Binder provides a sender UID, but
    // no PID. The per-operation Binder capability carries the generation.
    Status cancel(uint32_t uid, uint64_t id, Time now) {
        if (uid != kSystemUid) return Status::Denied;
        if (pending_ && id != 0 && pending_->cancellationId == id && now < pending_->due) {
            pending_ = Reply{Response::Canceled, 0, now};
        }
        return Status::Ok;
    }

    const std::optional<Reply>& pending() const { return pending_; }

    std::optional<Reply> takeReply(Time now) {
        if (!pending_ || now < pending_->due) return std::nullopt;
        const auto result = pending_;
        pending_.reset();
        if (result->response == Response::Closed) disconnect(active_);
        return result;
    }

    void disconnect(uint64_t session) {
        if (session != active_) return;
        pending_.reset();
        challenges_.clear();
        active_ = 0;
        ownerPid_ = 0;
    }

private:
    Admission reply(Response response, Time due, int64_t value = 0) {
        pending_ = Reply{response, value, due};
        return {Status::Ok};
    }

    Admission acquisitionError(Time due) {
        const auto id = ++serial_;
        pending_ = Reply{Response::UnableToProcess, 0, due, id};
        return {Status::Ok, id};
    }

    Admission generateChallenge(Time now) {
        for (auto it = challenges_.begin(); it != challenges_.end();) {
            if (it->second <= now) it = challenges_.erase(it);
            else ++it;
        }
        if (challenges_.size() == kMaxChallenges) return {Status::ChallengeUnavailable};
        for (unsigned i = 0; i < 8; ++i) {
            int64_t value;
            if (!randomChallenge_(&value)) break;
            if (value != 0 && challenges_.try_emplace(value, now + kChallengeLifetime).second) {
                return reply(Response::ChallengeGenerated, now, value);
            }
        }
        return {Status::ChallengeUnavailable};
    }

    const RandomChallenge randomChallenge_;
    // Challenges are scoped to the single active (sensor,user) session. Nothing
    // persists across a session close, owner death, or user switch.
    std::unordered_map<int64_t, Time> challenges_;
    std::optional<Reply> pending_;
    uint64_t serial_ = 0;
    uint64_t active_ = 0;
    int32_t ownerPid_ = 0;
};

} // namespace fingerprint
