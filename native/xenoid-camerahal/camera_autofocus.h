#pragma once

#include <cstdint>

namespace camera_provider {

// One instance per capture session, advanced only by successfully processed frames.
class CameraAutofocus {
public:
    struct Result {
        uint8_t state;
        float distance;
        uint8_t lensState;
    };

    void reset() { mode_ = 0; state_ = 0; scanFrames_ = 0; }

    Result advance(bool fixedFocus, uint8_t controlMode, uint8_t mode, uint8_t trigger) {
        if (fixedFocus || controlMode == 0 || mode == 0) {
            reset();
            return {0, 0.0f, 0};
        }
        if (mode != mode_) {
            reset();
            mode_ = mode;
        }
        bool continuous = mode == 3 || mode == 4;
        if (trigger == 2) {
            state_ = 0;
            scanFrames_ = 0;
            return {0, 1.2f, 0};
        }
        if (trigger == 1) {
            scanFrames_ = 3;
            state_ = 3;  // ACTIVE_SCAN
        }
        if (scanFrames_ > 0) {
            --scanFrames_;
            return {3, 1.2f, 1};
        }
        if (state_ == 3) state_ = 4;  // FOCUSED_LOCKED
        else if (continuous && state_ != 4) state_ = 2;  // PASSIVE_FOCUSED
        return {state_, 1.2f, 0};
    }

private:
    uint8_t mode_ = 0;
    uint8_t state_ = 0;
    unsigned scanFrames_ = 0;
};

}  // namespace camera_provider
