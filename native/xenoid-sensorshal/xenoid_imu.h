#ifndef XENOID_IMU_H
#define XENOID_IMU_H

#include <cmath>
#include <cstdint>
#include "../xenoid-input/xenoid_touch_impulse.h"

namespace xenoid {

struct AxisSample {
    float x, y, z;
};

struct ImuSample {
    AxisSample gravity;
    AxisSample linear;
    AxisSample gyro;
    AxisSample rotation;
    float rotationW;
};

class ImuSampler {
public:
    const ImuSample& sample(const xenoid_touch_impulse* impulse, int64_t nowNs,
                            float accelResolution, float gyroResolution) {
        if (timestamp_ == nowNs) return sample_;
        timestamp_ = nowNs;
        const double t = nowNs * 1e-9;
        constexpr double tau = 6.283185307179586;
        const float a = std::sin(tau * 0.8 * t);
        const float b = std::sin(tau * 1.1 * t + 1.3);
        const float c = std::sin(tau * 1.6 * t + 2.1);
        xenoid_touch_sample touch{};
        float response = 0.f;
        if (xenoid_touch_read(impulse, nowNs, &touch)) {
            const double dt = (nowNs - touch.boot_ns) * 1e-9;
            response = touch.amplitude * std::exp(-dt / 0.095) * std::sin(dt * 42.0);
        }
        sample_.gravity = {0.005f * a, 0.004f * b, 9.80665f};
        sample_.linear = {
            0.013f * a + gaussian() * accelResolution - response * touch.x_norm,
            0.011f * b + gaussian() * accelResolution - response * touch.y_norm,
            0.012f * c + gaussian() * accelResolution - response,
        };
        // A normal force applies roll and pitch about the supported phone's
        // center of rotation, slightly below the center of the display.
        const float roll = -response * (touch.y_norm + 0.1f);
        const float pitch = response * touch.x_norm;
        sample_.gyro = {
            0.0014f * a + gaussian() * gyroResolution + roll,
            0.0011f * b + gaussian() * gyroResolution + pitch,
            0.0013f * c + gaussian() * gyroResolution,
        };
        sample_.rotation = {0.001f * a + 0.02f * roll,
                            0.001f * b + 0.02f * pitch, 0.003f * c};
        const auto& q = sample_.rotation;
        sample_.rotationW = std::sqrt(1.f - q.x * q.x - q.y * q.y - q.z * q.z);
        return sample_;
    }

private:
    double uniform() {
        // High bits of xorshift64*: strictly inside (0, 1) for log().
        rng_ ^= rng_ >> 12;
        rng_ ^= rng_ << 25;
        rng_ ^= rng_ >> 27;
        return ((rng_ * UINT64_C(2685821657736338717) >> 32) + 0.5) / 4294967296.0;
    }

    float gaussian() {
        if (hasSpare_) {
            hasSpare_ = false;
            return spare_;
        }
        const double radius = std::sqrt(-2.0 * std::log(uniform()));
        const double angle = 6.283185307179586 * uniform();
        spare_ = radius * std::sin(angle);
        hasSpare_ = true;
        return radius * std::cos(angle);
    }

    uint64_t rng_ = UINT64_C(0x2e4b97f12cb3ac11);
    int64_t timestamp_ = -1;
    ImuSample sample_{};
    float spare_ = 0.f;
    bool hasSpare_ = false;
};

}  // namespace xenoid
#endif
