#pragma once

#include <algorithm>
#include <cstdint>
#include <vector>

namespace camera_provider {

class CameraRequestCancellation {
public:
    void cancelRequest() { requestCancelled_ = true; }

    template <typename Buffers>
    bool cancelsRequest(const Buffers& buffers) const {
        return requestCancelled_ || std::all_of(buffers.begin(), buffers.end(),
                [](const auto& buffer) { return buffer.cancelled; });
    }

    // A stream flush can drop individual buffers, but cannot revive a request
    // rejected for invalid settings or already cancelled by a session flush.
    template <typename Buffers>
    void flushStreams(Buffers& buffers, const std::vector<int32_t>& streamIds) const {
        if (requestCancelled_) return;
        for (auto& buffer : buffers) {
            if (std::find(streamIds.begin(), streamIds.end(), buffer.stream.id) != streamIds.end()) {
                buffer.cancelled = true;
            }
        }
    }

private:
    bool requestCancelled_ = false;
};

}  // namespace camera_provider
