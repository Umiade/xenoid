#include "radio_aidl_hal.hpp"

#include <aidl/android/hardware/radio/RadioIndicationType.h>
#include <aidl/android/hardware/radio/RadioResponseType.h>
#include <aidl/android/hardware/radio/modem/RadioState.h>
#include <aidl/android/hardware/radio/network/CellConnectionStatus.h>
#include <aidl/android/hardware/radio/network/CellInfoLte.h>
#include <aidl/android/hardware/radio/network/CellInfoRatSpecificInfo.h>
#include <aidl/android/hardware/radio/network/EutranBands.h>
#include <aidl/android/hardware/radio/network/OperatorInfo.h>
#include <android/log.h>

#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

extern "C" {
binder_status_t AServiceManager_addService(AIBinder*, const char*);
}

namespace xenoid::radio_hal {

namespace radio = aidl::android::hardware::radio;
namespace data = aidl::android::hardware::radio::data;
namespace messaging = aidl::android::hardware::radio::messaging;
namespace modem = aidl::android::hardware::radio::modem;
namespace network = aidl::android::hardware::radio::network;
namespace sim = aidl::android::hardware::radio::sim;
namespace voice = aidl::android::hardware::radio::voice;

namespace {

constexpr const char* kProfilePath = "/data/vendor/radio/xenoid/profile.v1";
constexpr char kProfileMagic[] = "XENOID_PROFILE_V1";
constexpr uint32_t kProfileVersion = 1;
constexpr uint32_t kProfileFields = 21;
constexpr size_t kProfileMaxBytes = 64 * 1024;

struct Sha256Context {
    uint32_t state[8];
    uint64_t bits;
    uint8_t block[64];
    size_t used;
};

constexpr uint32_t kSha256Constants[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

uint32_t rotateRight(uint32_t value, unsigned count) {
    return (value >> count) | (value << (32u - count));
}

uint32_t readBe32(const uint8_t* value) {
    return (static_cast<uint32_t>(value[0]) << 24)
            | (static_cast<uint32_t>(value[1]) << 16)
            | (static_cast<uint32_t>(value[2]) << 8)
            | static_cast<uint32_t>(value[3]);
}

void writeBe32(uint8_t* output, uint32_t value) {
    output[0] = static_cast<uint8_t>(value >> 24);
    output[1] = static_cast<uint8_t>(value >> 16);
    output[2] = static_cast<uint8_t>(value >> 8);
    output[3] = static_cast<uint8_t>(value);
}

void sha256Transform(Sha256Context* context, const uint8_t block[64]) {
    uint32_t words[64];
    for (size_t index = 0; index < 16; ++index) {
        words[index] = readBe32(block + index * 4);
    }
    for (size_t index = 16; index < 64; ++index) {
        uint32_t first = rotateRight(words[index - 15], 7)
                ^ rotateRight(words[index - 15], 18) ^ (words[index - 15] >> 3);
        uint32_t second = rotateRight(words[index - 2], 17)
                ^ rotateRight(words[index - 2], 19) ^ (words[index - 2] >> 10);
        words[index] = words[index - 16] + first + words[index - 7] + second;
    }
    uint32_t a = context->state[0];
    uint32_t b = context->state[1];
    uint32_t c = context->state[2];
    uint32_t d = context->state[3];
    uint32_t e = context->state[4];
    uint32_t f = context->state[5];
    uint32_t g = context->state[6];
    uint32_t h = context->state[7];
    for (size_t index = 0; index < 64; ++index) {
        uint32_t s1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
        uint32_t choice = (e & f) ^ ((~e) & g);
        uint32_t temporary1 = h + s1 + choice + kSha256Constants[index] + words[index];
        uint32_t s0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temporary2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + temporary1;
        d = c;
        c = b;
        b = a;
        a = temporary1 + temporary2;
    }
    context->state[0] += a;
    context->state[1] += b;
    context->state[2] += c;
    context->state[3] += d;
    context->state[4] += e;
    context->state[5] += f;
    context->state[6] += g;
    context->state[7] += h;
}

void sha256Init(Sha256Context* context) {
    std::memset(context, 0, sizeof(*context));
    context->state[0] = 0x6a09e667u;
    context->state[1] = 0xbb67ae85u;
    context->state[2] = 0x3c6ef372u;
    context->state[3] = 0xa54ff53au;
    context->state[4] = 0x510e527fu;
    context->state[5] = 0x9b05688cu;
    context->state[6] = 0x1f83d9abu;
    context->state[7] = 0x5be0cd19u;
}

void sha256Update(Sha256Context* context, const uint8_t* value, size_t length) {
    context->bits += static_cast<uint64_t>(length) * 8u;
    while (length) {
        size_t available = sizeof(context->block) - context->used;
        size_t count = length < available ? length : available;
        std::memcpy(context->block + context->used, value, count);
        context->used += count;
        value += count;
        length -= count;
        if (context->used == sizeof(context->block)) {
            sha256Transform(context, context->block);
            context->used = 0;
        }
    }
}

void sha256Final(Sha256Context* context, uint8_t output[32]) {
    context->block[context->used++] = 0x80;
    if (context->used > 56) {
        std::memset(context->block + context->used, 0, 64 - context->used);
        sha256Transform(context, context->block);
        context->used = 0;
    }
    std::memset(context->block + context->used, 0, 56 - context->used);
    for (size_t index = 0; index < 8; ++index) {
        context->block[63 - index] = static_cast<uint8_t>(context->bits >> (index * 8));
    }
    sha256Transform(context, context->block);
    for (size_t index = 0; index < 8; ++index) {
        writeBe32(output + index * 4, context->state[index]);
    }
    std::memset(context, 0, sizeof(*context));
}

uint16_t fieldId(const uint8_t* value) {
    return static_cast<uint16_t>((static_cast<uint16_t>(value[0]) << 8) | value[1]);
}

int copyStringField(char* output, size_t capacity, const uint8_t* value, size_t length) {
    if (!length || length >= capacity || std::memchr(value, 0, length)) return -1;
    std::memcpy(output, value, length);
    output[length] = 0;
    return 0;
}

int parseNumericField(uint32_t* output, const uint8_t* value, size_t length) {
    if (length != 4) return -1;
    *output = readBe32(value);
    return 0;
}

int parseSignedField(int32_t* output, const uint8_t* value, size_t length) {
    uint32_t encoded;
    if (parseNumericField(&encoded, value, length) != 0) return -1;
    *output = static_cast<int32_t>(encoded);
    return 0;
}

int validateProfileValues(const RadioProfile& value) {
    size_t mccLength = std::strlen(value.mcc);
    size_t mncLength = std::strlen(value.mnc);
    if (mccLength != 3 || (mncLength != 2 && mncLength != 3)
            || std::strlen(value.imsi) != 15 || std::strlen(value.iccid) != 20
            || value.msisdn[0] != '+' || std::strlen(value.digest) != 64
            || value.tac < 1 || value.tac > 65535 || value.eci < 1
            || value.eci > 268435455 || value.pci > 503 || value.earfcn > 262143
            || value.band < 1 || value.band > 256 || value.rsrp > -44
            || value.rsrp < -140 || value.rsrq > -3 || value.rsrq < -20
            || value.rssnr < -200 || value.rssnr > 300 || value.cqi > 15
            || value.bandwidthKhz != 10000) {
        return -1;
    }
    for (const char* cursor = value.mcc; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return -1;
    }
    for (const char* cursor = value.mnc; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return -1;
    }
    for (const char* cursor = value.imsi; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return -1;
    }
    for (const char* cursor = value.iccid; *cursor; ++cursor) {
        if (*cursor < '0' || *cursor > '9') return -1;
    }
    return std::strncmp(value.imsi, value.mcc, 3) == 0
                    && std::strncmp(value.imsi + 3, value.mnc, mncLength) == 0
            ? 0
            : -1;
}

int parseProfile(const uint8_t* file, size_t length, RadioProfile* output) {
    const size_t headerSize = sizeof(kProfileMagic) + 8;
    if (length < headerSize + 32 || length > kProfileMaxBytes
            || std::memcmp(file, kProfileMagic, sizeof(kProfileMagic)) != 0
            || readBe32(file + sizeof(kProfileMagic)) != kProfileVersion
            || readBe32(file + sizeof(kProfileMagic) + 4) != kProfileFields) {
        return -1;
    }
    const uint8_t* cursor = file + headerSize;
    const uint8_t* digest = file + length - 32;
    Sha256Context hash;
    uint8_t actual[32];
    sha256Init(&hash);
    sha256Update(&hash, cursor, static_cast<size_t>(digest - cursor));
    sha256Final(&hash, actual);
    if (std::memcmp(actual, digest, sizeof(actual)) != 0) return -1;
    std::memset(output, 0, sizeof(*output));
    uint16_t previous = 0;
    unsigned seen = 0;
    while (cursor < digest) {
        if (static_cast<size_t>(digest - cursor) < 6) return -1;
        uint16_t id = fieldId(cursor);
        uint32_t fieldLength = readBe32(cursor + 2);
        cursor += 6;
        if (id <= previous || id < 1 || id > kProfileFields || fieldLength == 0
                || fieldLength > 8192
                || static_cast<size_t>(digest - cursor) < fieldLength) {
            return -1;
        }
        const uint8_t* value = cursor;
        int result = 0;
        switch (id) {
            case 1:
                result = copyStringField(output->mcc, sizeof(output->mcc), value, fieldLength);
                break;
            case 2:
                result = copyStringField(output->mnc, sizeof(output->mnc), value, fieldLength);
                break;
            case 3:
                result = copyStringField(output->imsi, sizeof(output->imsi), value, fieldLength);
                break;
            case 4:
                result = copyStringField(output->iccid, sizeof(output->iccid), value, fieldLength);
                break;
            case 5:
                result = copyStringField(
                        output->msisdn, sizeof(output->msisdn), value, fieldLength);
                break;
            case 6:
                result = copyStringField(
                        output->carrier, sizeof(output->carrier), value, fieldLength);
                break;
            case 7:
                result = copyStringField(output->apn, sizeof(output->apn), value, fieldLength);
                break;
            case 8:
                result = parseNumericField(&output->tac, value, fieldLength);
                break;
            case 9:
                result = parseNumericField(&output->eci, value, fieldLength);
                break;
            case 10:
                result = parseNumericField(&output->pci, value, fieldLength);
                break;
            case 11:
                result = parseNumericField(&output->earfcn, value, fieldLength);
                break;
            case 12:
                result = parseNumericField(&output->band, value, fieldLength);
                break;
            case 13:
                result = parseSignedField(&output->rsrp, value, fieldLength);
                break;
            case 14:
                result = parseSignedField(&output->rsrq, value, fieldLength);
                break;
            case 15:
                result = parseSignedField(&output->rssnr, value, fieldLength);
                break;
            case 16:
                result = parseNumericField(&output->cqi, value, fieldLength);
                break;
            case 17:
                result = parseNumericField(&output->timingAdvance, value, fieldLength);
                break;
            case 18:
                result = copyStringField(
                        output->locales, sizeof(output->locales), value, fieldLength);
                break;
            case 19:
                result = copyStringField(
                        output->timezone, sizeof(output->timezone), value, fieldLength);
                break;
            case 20:
                result = copyStringField(
                        output->digest, sizeof(output->digest), value, fieldLength);
                break;
            case 21:
                result = parseNumericField(&output->bandwidthKhz, value, fieldLength);
                break;
            default:
                return -1;
        }
        if (result != 0) return -1;
        cursor += fieldLength;
        previous = id;
        ++seen;
    }
    return cursor == digest && seen == kProfileFields && validateProfileValues(*output) == 0
            ? 0
            : -1;
}

bool loadStagedProfileFile(RadioProfile* output, struct stat* statOut) {
    int descriptor = open(kProfilePath, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) return false;
    struct stat info{};
    if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size <= 0
            || info.st_size > static_cast<off_t>(kProfileMaxBytes)
            || (info.st_mode & 0777) != 0640 || info.st_uid != 1001 || info.st_gid != 1001) {
        close(descriptor);
        return false;
    }
    size_t length = static_cast<size_t>(info.st_size);
    auto* data = static_cast<uint8_t*>(std::malloc(length));
    if (!data) {
        close(descriptor);
        return false;
    }
    size_t used = 0;
    bool loaded = false;
    while (used < length) {
        ssize_t count = read(descriptor, data + used, length - used);
        if (count <= 0) goto done;
        used += static_cast<size_t>(count);
    }
    if (read(descriptor, data, 1) != 0) goto done;
    if (parseProfile(data, length, output) != 0) goto done;
    if (statOut) *statOut = info;
    loaded = true;
done:
    std::memset(data, 0, length);
    std::free(data);
    close(descriptor);
    return loaded;
}

std::string profileSignature(const RadioProfile& profile, bool staged) {
    std::string sig = staged ? "S:" : "B:";
    sig += profile.digest;
    sig += ':';
    sig += profile.iccid;
    return sig;
}

bool addServiceChecked(AIBinder* binder, const char* descriptor, const char* slot) {
    std::string instance = std::string(descriptor) + "/" + slot;
    binder_status_t status = AServiceManager_addService(binder, instance.c_str());
    if (status != STATUS_OK) {
        __android_log_print(
                ANDROID_LOG_ERROR, kLogTag, "registration failed for %s: %d",
                instance.c_str(), status);
        return false;
    }
    __android_log_print(ANDROID_LOG_INFO, kLogTag, "registered %s", instance.c_str());
    return true;
}

}  // namespace

ProfileStore::ProfileStore() {
    bootstrapProfile(&cached_);
}

void ProfileStore::bootstrapProfile(RadioProfile* output) {
    std::memset(output, 0, sizeof(*output));
    std::snprintf(output->mcc, sizeof(output->mcc), "001");
    std::snprintf(output->mnc, sizeof(output->mnc), "01");
    std::snprintf(output->imsi, sizeof(output->imsi), "001010123456789");
    std::snprintf(output->iccid, sizeof(output->iccid), "89001010123456789014");
    std::snprintf(output->msisdn, sizeof(output->msisdn), "+10000000000");
    std::snprintf(output->carrier, sizeof(output->carrier), "Android Test");
    std::snprintf(output->apn, sizeof(output->apn), "internet");
    std::snprintf(output->locales, sizeof(output->locales), "en-US");
    std::snprintf(output->timezone, sizeof(output->timezone), "America/New_York");
    std::memset(output->digest, '0', 64);
    output->digest[64] = 0;
    output->tac = 1;
    output->eci = 1;
    output->pci = 1;
    output->earfcn = 1300;
    output->band = 3;
    output->rsrp = -90;
    output->rsrq = -12;
    output->rssnr = 100;
    output->cqi = 12;
    output->timingAdvance = 1;
    output->bandwidthKhz = 10000;
}

bool ProfileStore::loadStagedIccid(std::string* iccId) {
    iccId->clear();
    RadioProfile profile{};
    bool ok = loadStagedProfileFile(&profile, nullptr);
    if (ok) {
        *iccId = profile.iccid;
    }
    std::memset(&profile, 0, sizeof(profile));
    return ok;
}

RadioProfile ProfileStore::current(bool* changed) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto snapshot = [&]() {
        if (changed) *changed = std::exchange(changePending_, false);
        return cached_;
    };

    struct stat st{};
    if (lstat(kProfilePath, &st) == 0) {
        if (initialized_ && hasStaged_ && st.st_dev == lastDev_ && st.st_ino == lastIno_
                && st.st_size == lastSize_ && st.st_mtim.tv_sec == lastMtimeSec_
                && st.st_mtim.tv_nsec == lastMtimeNsec_) {
            return snapshot();
        }
        RadioProfile fresh{};
        struct stat loadedStat{};
        if (loadStagedProfileFile(&fresh, &loadedStat)) {
            cached_ = fresh;
            hasStaged_ = true;
            lastDev_ = loadedStat.st_dev;
            lastIno_ = loadedStat.st_ino;
            lastSize_ = loadedStat.st_size;
            lastMtimeSec_ = loadedStat.st_mtim.tv_sec;
            lastMtimeNsec_ = loadedStat.st_mtim.tv_nsec;
            std::string sig = profileSignature(cached_, true);
            if (initialized_ && sig != lastSignature_) changePending_ = true;
            if (!initialized_ || sig != lastSignature_) {
                __android_log_print(
                        ANDROID_LOG_INFO, kLogTag,
                        "loaded staged cellular profile mcc=%s mnc=%s carrier=%s",
                        cached_.mcc, cached_.mnc, cached_.carrier);
            }
            lastSignature_ = std::move(sig);
            initialized_ = true;
            return snapshot();
        }
    }

    if (!initialized_ || hasStaged_) {
        logProfileFallbackOnce();
        bootstrapProfile(&cached_);
        hasStaged_ = false;
        lastDev_ = 0;
        lastIno_ = 0;
        lastSize_ = 0;
        lastMtimeSec_ = 0;
        lastMtimeNsec_ = 0;
        std::string sig = profileSignature(cached_, false);
        if (initialized_ && sig != lastSignature_) changePending_ = true;
        lastSignature_ = std::move(sig);
        initialized_ = true;
    }
    return snapshot();
}

void logProfileFallbackOnce() {
    static std::atomic_flag logged = ATOMIC_FLAG_INIT;
    if (!logged.test_and_set()) {
        __android_log_print(
                ANDROID_LOG_WARN, kLogTag, "staged cellular profile unavailable or invalid");
    }
}

radio::RadioResponseInfo responseInfo(int32_t serial, radio::RadioError error) {
    radio::RadioResponseInfo info;
    info.type = radio::RadioResponseType::SOLICITED;
    info.serial = serial;
    info.error = error;
    return info;
}

::ndk::ScopedAStatus notReady() {
    return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
}

network::CellIdentityLte buildCellIdentityLte(const RadioProfile& profile) {
    network::CellIdentityLte id{};
    id.mcc = profile.mcc;
    id.mnc = profile.mnc;
    id.ci = static_cast<int32_t>(profile.eci);
    id.pci = static_cast<int32_t>(profile.pci);
    id.tac = static_cast<int32_t>(profile.tac);
    id.earfcn = static_cast<int32_t>(profile.earfcn);
    id.operatorNames.alphaLong = profile.carrier;
    id.operatorNames.alphaShort = profile.carrier;
    id.operatorNames.operatorNumeric = std::string(profile.mcc) + profile.mnc;
    id.operatorNames.status = network::OperatorInfo::STATUS_CURRENT;
    id.bandwidth = static_cast<int32_t>(profile.bandwidthKhz);
    id.bands = {static_cast<network::EutranBands>(profile.band)};
    return id;
}

network::LteSignalStrength buildLteSignalStrength(const RadioProfile& profile) {
    network::LteSignalStrength lte{};
    lte.signalStrength = 99;
    lte.rsrp = -profile.rsrp;
    lte.rsrq = -profile.rsrq;
    lte.rssnr = profile.rssnr;
    lte.cqi = static_cast<int32_t>(profile.cqi);
    lte.timingAdvance = static_cast<int32_t>(profile.timingAdvance);
    lte.cqiTableIndex = INT_MAX;
    return lte;
}

network::SignalStrength buildSignalStrength(const RadioProfile& profile) {
    network::SignalStrength signal{};
    signal.gsm.signalStrength = 99;
    signal.gsm.bitErrorRate = 99;
    signal.gsm.timingAdvance = INT_MAX;

    signal.cdma.dbm = INT_MAX;
    signal.cdma.ecio = INT_MAX;

    signal.evdo.dbm = INT_MAX;
    signal.evdo.ecio = INT_MAX;
    signal.evdo.signalNoiseRatio = INT_MAX;

    signal.lte = buildLteSignalStrength(profile);

    signal.tdscdma.signalStrength = INT_MAX;
    signal.tdscdma.bitErrorRate = INT_MAX;
    signal.tdscdma.rscp = INT_MAX;

    signal.wcdma.signalStrength = 99;
    signal.wcdma.bitErrorRate = 99;
    signal.wcdma.rscp = 255;
    signal.wcdma.ecno = 255;

    signal.nr.ssRsrp = INT_MAX;
    signal.nr.ssRsrq = INT_MAX;
    signal.nr.ssSinr = INT_MAX;
    signal.nr.csiRsrp = INT_MAX;
    signal.nr.csiRsrq = INT_MAX;
    signal.nr.csiSinr = INT_MAX;
    signal.nr.csiCqiTableIndex = INT_MAX;
    return signal;
}

std::vector<network::CellInfo> buildCellInfoList(const RadioProfile& profile) {
    network::CellInfoLte lteInfo{};
    lteInfo.cellIdentityLte = buildCellIdentityLte(profile);
    lteInfo.signalStrengthLte = buildLteSignalStrength(profile);

    network::CellInfo cell{};
    cell.registered = true;
    cell.connectionStatus = network::CellConnectionStatus::PRIMARY_SERVING;
    cell.ratSpecificInfo =
            network::CellInfoRatSpecificInfo::make<network::CellInfoRatSpecificInfo::lte>(
                    std::move(lteInfo));
    return {std::move(cell)};
}

RadioServiceState RadioAidlHub::state() {
    std::lock_guard<std::mutex> lock(mutex_);
    return state_;
}

void RadioAidlHub::setEnabled(RadioSwitch which, bool enabled) {
    RadioServiceState before, after;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        before = state_;
        bool* flag = nullptr;
        switch (which) {
            case RadioSwitch::Power: flag = &state_.radioPowerOn; break;
            case RadioSwitch::Modem: flag = &state_.modemEnabled; break;
            case RadioSwitch::UiccApplications: flag = &state_.uiccAppsEnabled; break;
            case RadioSwitch::Data: flag = &state_.dataAllowed; break;
        }
        if (*flag == enabled) return;
        *flag = enabled;
        if (!state_.dataPermitted()) state_.dataCallActive = false;
        after = state_;
    }
    // These are framework data-plane controls, not host-link controls. Never
    // tear down rmnet_data0: it also carries the lease-owned management path.
    if (!after.dataPermitted()) {
        if (auto ind = dataIndication()) {
            ind->dataCallListChanged(radio::RadioIndicationType::UNSOLICITED, {});
        }
    }
    if (before.radioOn() != after.radioOn()) {
        if (auto ind = modemIndication()) {
            ind->radioStateChanged(radio::RadioIndicationType::UNSOLICITED,
                    after.radioOn() ? modem::RadioState::ON : modem::RadioState::OFF);
        }
    }
    if (which == RadioSwitch::UiccApplications) {
        if (auto ind = simIndication()) {
            ind->simStatusChanged(radio::RadioIndicationType::UNSOLICITED);
        }
    }
    emitNetworkUpdated(profileStore.current());
}

bool RadioAidlHub::activateDataCall(int32_t pduSessionId) {
    std::lock_guard<std::mutex> lock(mutex_);
    // Recheck after querying the link: another service may have powered down.
    if (!state_.dataPermitted()) return false;
    state_.pduSessionId = pduSessionId;
    state_.dataCallActive = true;
    return true;
}

void RadioAidlHub::deactivateDataCall() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        state_.dataCallActive = false;
    }
    if (auto ind = dataIndication()) {
        ind->dataCallListChanged(radio::RadioIndicationType::UNSOLICITED, {});
    }
}

void RadioAidlHub::setModemIndication(std::shared_ptr<modem::IRadioModemIndication> ind) {
    std::lock_guard<std::mutex> lock(mutex_);
    modemInd_ = std::move(ind);
}

void RadioAidlHub::setSimIndication(std::shared_ptr<sim::IRadioSimIndication> ind) {
    std::lock_guard<std::mutex> lock(mutex_);
    simInd_ = std::move(ind);
}

void RadioAidlHub::setNetworkIndication(std::shared_ptr<network::IRadioNetworkIndication> ind) {
    std::lock_guard<std::mutex> lock(mutex_);
    networkInd_ = std::move(ind);
}

void RadioAidlHub::setDataIndication(std::shared_ptr<data::IRadioDataIndication> ind) {
    std::lock_guard<std::mutex> lock(mutex_);
    dataInd_ = std::move(ind);
}

std::shared_ptr<modem::IRadioModemIndication> RadioAidlHub::modemIndication() {
    std::lock_guard<std::mutex> lock(mutex_);
    return modemInd_;
}

std::shared_ptr<sim::IRadioSimIndication> RadioAidlHub::simIndication() {
    std::lock_guard<std::mutex> lock(mutex_);
    return simInd_;
}

std::shared_ptr<network::IRadioNetworkIndication> RadioAidlHub::networkIndication() {
    std::lock_guard<std::mutex> lock(mutex_);
    return networkInd_;
}

std::shared_ptr<data::IRadioDataIndication> RadioAidlHub::dataIndication() {
    std::lock_guard<std::mutex> lock(mutex_);
    return dataInd_;
}

void RadioAidlHub::emitCellInfoList(const RadioProfile& profile) {
    auto ind = networkIndication();
    if (!ind) return;
    ind->cellInfoList(radio::RadioIndicationType::UNSOLICITED,
            state().registered() ? buildCellInfoList(profile) : std::vector<network::CellInfo>{});
}

void RadioAidlHub::emitNetworkUpdated(const RadioProfile& profile) {
    if (auto ind = networkIndication()) {
        bool registered = state().registered();
        ind->networkStateChanged(radio::RadioIndicationType::UNSOLICITED);
        if (registered) {
            ind->currentSignalStrength(
                    radio::RadioIndicationType::UNSOLICITED, buildSignalStrength(profile));
        }
        ind->cellInfoList(radio::RadioIndicationType::UNSOLICITED,
                registered ? buildCellInfoList(profile) : std::vector<network::CellInfo>{});
    }
}

void RadioAidlHub::emitProfileUpdated(const RadioProfile& profile) {
    if (auto ind = simIndication()) {
        ind->simStatusChanged(radio::RadioIndicationType::UNSOLICITED);
    }
    emitNetworkUpdated(profile);
}

bool registerRadioAidlServices(RadioAidlServices* out) {
    auto hub = std::make_shared<RadioAidlHub>();
    // Prime profile store once at startup so subsequent poll checks only detect actual changes.
    (void)hub->profileStore.current();

    RadioAidlServices services;
    services.hub = hub;
    services.modem = makeRadioModemService(hub);
    services.sim = makeRadioSimService(hub);
    services.network = makeRadioNetworkService(hub);
    services.data = makeRadioDataService(hub);
    services.voice = makeRadioVoiceService(hub);
    services.messaging = makeRadioMessagingService(hub);

    bool ok = addServiceChecked(
                      services.modem->asBinder().get(), modem::IRadioModem::descriptor, "slot1")
            && addServiceChecked(
                    services.sim->asBinder().get(), sim::IRadioSim::descriptor, "slot1")
            && addServiceChecked(
                    services.network->asBinder().get(), network::IRadioNetwork::descriptor, "slot1")
            && addServiceChecked(
                    services.data->asBinder().get(), data::IRadioData::descriptor, "slot1")
            && addServiceChecked(
                    services.voice->asBinder().get(), voice::IRadioVoice::descriptor, "slot1")
            && addServiceChecked(
                    services.messaging->asBinder().get(), messaging::IRadioMessaging::descriptor,
                    "slot1");
    if (!ok) return false;
    *out = std::move(services);
    return true;
}

}  // namespace xenoid::radio_hal
