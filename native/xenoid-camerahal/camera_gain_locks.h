#pragma once

#include <cstdint>

namespace camera_provider {

class CameraGainLocks {
public:
    struct Gains { int32_t exposure, red, blue; };

    Gains apply(Gains sampled, bool exposureLocked, bool whiteBalanceLocked) {
        if (!initialized_ || !exposureLocked) gains_.exposure = sampled.exposure;
        if (!initialized_ || !whiteBalanceLocked) {
            gains_.red = sampled.red;
            gains_.blue = sampled.blue;
        }
        initialized_ = true;
        return gains_;
    }

    void reset() { initialized_ = false; }

private:
    bool initialized_ = false;
    Gains gains_ = {4096, 4096, 4096};
};

}  // namespace camera_provider
