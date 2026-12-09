// NDK half of the DRM identity probe: validates identity on a directly
// constructed plugin without advertising support or opening a session.
#include <jni.h>
#include <media/NdkMediaDrm.h>
#include <sys/system_properties.h>
#include <android/log.h>

#include <cstdint>
#include <string>

namespace {

const uint8_t kWidevineUuid[16] = {
    0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce,
    0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed,
};
constexpr int kCloseStressIterations = 8;

static std::string hexOf(const uint8_t *data, size_t size) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (size_t i = 0; i < size; ++i) {
    out.push_back(digits[data[i] >> 4]);
    out.push_back(digits[data[i] & 15]);
  }
  return out;
}

static std::string quote(const std::string &value) {
  std::string out = "\"";
  for (char item : value) {
    if (item == '\\' || item == '"') out.push_back('\\');
    out.push_back(item);
  }
  out.push_back('"');
  return out;
}

}  // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_org_example_drmidentityprobe_ProbeActivity_nativeCreateIdentity(JNIEnv *, jclass) {
  return reinterpret_cast<jlong>(AMediaDrm_createByUUID(kWidevineUuid));
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_drmidentityprobe_ProbeActivity_nativeReadIdentity(
    JNIEnv *env, jclass, jlong handle) {
  auto *drm = reinterpret_cast<AMediaDrm *>(handle);
  AMediaDrmByteArray id = {};
  if (AMediaDrm_getPropertyByteArray(drm, "deviceUniqueId", &id) != AMEDIA_OK
      || id.ptr == nullptr || id.length != 16) {
    return nullptr;
  }
  return env->NewStringUTF(hexOf(id.ptr, id.length).c_str());
}

extern "C" JNIEXPORT void JNICALL
Java_org_example_drmidentityprobe_ProbeActivity_nativeReleaseIdentity(
    JNIEnv *, jclass, jlong handle) {
  AMediaDrm_release(reinterpret_cast<AMediaDrm *>(handle));
}

extern "C" JNIEXPORT jstring JNICALL
Java_org_example_drmidentityprobe_ProbeActivity_nativeProbe(
    JNIEnv *env, jclass) {
  std::string out = "{";
  __android_log_write(4, "XenoidDrmIdentityProbe", "PHASE ndk-isCrypto");
  bool supported = AMediaDrm_isCryptoSchemeSupported(kWidevineUuid, nullptr);
  out += "\"supported\":" + std::string(supported ? "true" : "false");
  out += ",\"mimeSupported\":" + std::string(
      AMediaDrm_isCryptoSchemeSupported(kWidevineUuid, "video/mp4") ? "true" : "false");
  __android_log_write(4, "XenoidDrmIdentityProbe", "PHASE ndk-createByUUID");
  AMediaDrm *drm = AMediaDrm_createByUUID(kWidevineUuid);
  if (drm == nullptr) {
    out += ",\"ok\":false,\"error\":\"create_by_uuid_failed\"}";
    return env->NewStringUTF(out.c_str());
  }

  // App-visibility assertion: the staged identity property must behave as a
  // nonexistent property inside this app process (the DRM bridge reads it
  // through the real RTLD_NEXT symbols, bypassing this interposition).
  const void *hiddenPropInfo = __system_property_find("persist.xenoid.drm.id");
  char hiddenPropValue[PROP_VALUE_MAX];
  hiddenPropValue[0] = '\0';
  int hiddenPropLength =
      __system_property_get("persist.xenoid.drm.id", hiddenPropValue);
  out += ",\"hiddenPropFindNull\":"
      + std::string(hiddenPropInfo == nullptr ? "true" : "false");
  out += ",\"hiddenPropGetLength\":" + std::to_string(hiddenPropLength);
  out += ",\"hiddenPropGetValueEmpty\":"
      + std::string(hiddenPropValue[0] == '\0' ? "true" : "false");

  const char *vendor = nullptr;
  const char *version = nullptr;
  const char *description = nullptr;
  const char *algorithms = nullptr;
  if (AMediaDrm_getPropertyString(drm, "vendor", &vendor) == AMEDIA_OK && vendor) {
    out += ",\"vendor\":" + quote(vendor);
  }
  if (AMediaDrm_getPropertyString(drm, "version", &version) == AMEDIA_OK && version) {
    out += ",\"version\":" + quote(version);
  }
  if (AMediaDrm_getPropertyString(drm, "description", &description) == AMEDIA_OK
      && description) {
    out += ",\"description\":" + quote(description);
  }
  if (AMediaDrm_getPropertyString(drm, "algorithms", &algorithms) == AMEDIA_OK
      && algorithms) {
    out += ",\"algorithms\":" + quote(algorithms);
  }
  // Android 13 NdkMediaDrm translates IDrm ERROR_DRM_CANNOT_HANDLE to
  // AMEDIA_ERROR_INVALID_PARAMETER. An unmapped status is merely UNKNOWN.
  AMediaDrmSessionId session = {};
  media_status_t opened = AMediaDrm_openSession(drm, &session);
  bool playbackUnsupported = opened == AMEDIA_ERROR_INVALID_PARAMETER
      && session.ptr == nullptr && session.length == 0;
  if (opened == AMEDIA_OK) AMediaDrm_closeSession(drm, &session);
  const uint8_t *provisionRequest = nullptr;
  size_t provisionRequestSize = 0;
  const char *provisionUrl = nullptr;
  playbackUnsupported &= AMediaDrm_getProvisionRequest(
      drm, &provisionRequest, &provisionRequestSize, &provisionUrl)
      == AMEDIA_ERROR_INVALID_PARAMETER && provisionRequest == nullptr
      && provisionRequestSize == 0 && provisionUrl == nullptr;
  for (const char *property : {"securityLevel", "hdcpLevel", "maxHdcpLevel"}) {
    const char *value = nullptr;
    playbackUnsupported &= AMediaDrm_getPropertyString(drm, property, &value)
        == AMEDIA_ERROR_INVALID_PARAMETER && value == nullptr;
  }
  out += ",\"playbackUnsupported\":" + std::string(playbackUnsupported ? "true" : "false");

  AMediaDrmByteArray deviceId = {};
  std::string deviceIdHex;
  if (AMediaDrm_getPropertyByteArray(drm, "deviceUniqueId", &deviceId)
          == AMEDIA_OK && deviceId.ptr != nullptr) {
    deviceIdHex = hexOf(deviceId.ptr, deviceId.length);
    out += ",\"deviceUniqueId\":" + quote(deviceIdHex);
  }
  AMediaDrmByteArray sameObjectRepeatedId = {};
  bool secondReadSucceeded =
      AMediaDrm_getPropertyByteArray(
              drm, "deviceUniqueId", &sameObjectRepeatedId) == AMEDIA_OK
      && sameObjectRepeatedId.ptr != nullptr;
  bool sameObjectRepeatMatches =
      secondReadSucceeded
      && deviceIdHex == hexOf(
              sameObjectRepeatedId.ptr, sameObjectRepeatedId.length);
  // Two consecutive reads on ONE object must both deliver exactly 16 bytes;
  // this regresses the android::Vector clear-then-refill reuse bug.
  bool sameObjectRepeatBytes16 =
      deviceId.ptr != nullptr && sameObjectRepeatedId.ptr != nullptr
      && deviceId.length == 16 && sameObjectRepeatedId.length == 16;
  out += ",\"sameObjectRepeatDeviceUniqueIdMatches\":"
      + std::string(sameObjectRepeatMatches ? "true" : "false");
  out += ",\"sameObjectRepeatDeviceUniqueIdBytes16\":"
      + std::string(sameObjectRepeatBytes16 ? "true" : "false");

  AMediaDrm_release(drm);
  AMediaDrm *repeated = AMediaDrm_createByUUID(kWidevineUuid);
  bool repeatMatches = false;
  if (repeated != nullptr) {
    AMediaDrmByteArray repeatedId = {};
    if (AMediaDrm_getPropertyByteArray(repeated, "deviceUniqueId", &repeatedId)
            == AMEDIA_OK && repeatedId.ptr != nullptr) {
      repeatMatches = deviceIdHex == hexOf(repeatedId.ptr, repeatedId.length);
    }
    AMediaDrm_release(repeated);
  }
  out += ",\"repeatCreateSucceeded\":"
      + std::string(repeated != nullptr ? "true" : "false");
  out += ",\"repeatDeviceUniqueIdMatches\":"
      + std::string(repeatMatches ? "true" : "false");
  bool closeStressSucceeded = true;
  for (int iteration = 0; iteration < kCloseStressIterations; ++iteration) {
    AMediaDrm *closeStress = AMediaDrm_createByUUID(kWidevineUuid);
    if (closeStress == nullptr) {
      closeStressSucceeded = false;
      continue;
    }
    AMediaDrmByteArray closeStressId = {};
    if (AMediaDrm_getPropertyByteArray(
            closeStress, "deviceUniqueId", &closeStressId) != AMEDIA_OK
        || closeStressId.ptr == nullptr
        || deviceIdHex != hexOf(closeStressId.ptr, closeStressId.length)) {
      closeStressSucceeded = false;
    }
    AMediaDrm_release(closeStress);
  }
  out += ",\"closeStressIterations\":" + std::to_string(kCloseStressIterations);
  out += ",\"closeStressSucceeded\":"
      + std::string(closeStressSucceeded ? "true" : "false");
  out += ",\"ok\":true}";
  return env->NewStringUTF(out.c_str());
}
