// Persistence, legacy-migration detection, and staged-config fingerprinting
// for the standalone KeyMint HAL service. Kept free of AIDL headers so host
// contract tests can compile and exercise the exact filesystem state machine.

#ifndef TEESIM_KEYMINT_PERSISTENCE_H
#define TEESIM_KEYMINT_PERSISTENCE_H

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__) || defined(__ANDROID__)
#include <sys/random.h>
#endif

#include <array>
#include <string>
#include <vector>

namespace km_persist {

constexpr size_t kRootSeedLen = 16;
constexpr size_t kMaxBootBlobLen = 128;
constexpr uint8_t kBootMagic[4] = {'K', 'M', 'B', '1'};

struct PersistedBootConfig {
  uint32_t os_version = 160000;
  uint32_t os_patchlevel = 202508;
  uint32_t vendor_patchlevel = 20250805;
  uint32_t boot_patchlevel = 20240101;
  int32_t verified_boot_state = 0;
  int32_t attest_version_tee = 400;
  int32_t attest_version_strongbox = 400;
  bool device_locked = true;
  std::vector<uint8_t> vb_key = std::vector<uint8_t>(32, 0);
  std::vector<uint8_t> vb_hash = std::vector<uint8_t>(32, 0);

  bool operator==(const PersistedBootConfig& o) const {
    return os_version == o.os_version &&
           os_patchlevel == o.os_patchlevel &&
           vendor_patchlevel == o.vendor_patchlevel &&
           boot_patchlevel == o.boot_patchlevel &&
           verified_boot_state == o.verified_boot_state &&
           attest_version_tee == o.attest_version_tee &&
           attest_version_strongbox == o.attest_version_strongbox &&
           device_locked == o.device_locked &&
           vb_key == o.vb_key &&
           vb_hash == o.vb_hash;
  }
};

using RandomFillFn = bool (*)(uint8_t* out, size_t len);

inline bool IsAllZeroSeed(const std::array<uint8_t, kRootSeedLen>& seed) {
  uint8_t acc = 0;
  for (uint8_t b : seed) acc |= b;
  return acc == 0;
}

inline bool DefaultFillRandom(uint8_t* out, size_t len) {
  if (!out && len > 0) return false;
#if defined(__linux__) || defined(__ANDROID__)
  size_t done = 0;
  while (done < len) {
    ssize_t rc = getrandom(out + done, len - done, 0);
    if (rc < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    done += static_cast<size_t>(rc);
  }
  return true;
#elif defined(__APPLE__)
  arc4random_buf(out, len);
  return true;
#else
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  size_t done = 0;
  while (done < len) {
    ssize_t rc = read(fd, out + done, len - done);
    if (rc < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return false;
    }
    if (rc == 0) {
      close(fd);
      return false;
    }
    done += static_cast<size_t>(rc);
  }
  close(fd);
  return true;
#endif
}

inline bool StatMtimeBeforeCtime(const struct stat& db_st, const struct stat& init_st) {
#if defined(__APPLE__)
  const auto db_sec = db_st.st_mtimespec.tv_sec;
  const auto db_nsec = db_st.st_mtimespec.tv_nsec;
  const auto init_sec = init_st.st_ctimespec.tv_sec;
  const auto init_nsec = init_st.st_ctimespec.tv_nsec;
#else
  const auto db_sec = db_st.st_mtim.tv_sec;
  const auto db_nsec = db_st.st_mtim.tv_nsec;
  const auto init_sec = init_st.st_ctim.tv_sec;
  const auto init_nsec = init_st.st_ctim.tv_nsec;
#endif
  if (db_sec != init_sec) return db_sec < init_sec;
  return db_nsec < init_nsec;
}

inline bool WriteFull(int fd, const uint8_t* data, size_t len) {
  size_t done = 0;
  while (done < len) {
    ssize_t rc = write(fd, data + done, len - done);
    if (rc < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    done += static_cast<size_t>(rc);
  }
  return true;
}

inline bool ReadExactChecked0600(const std::string& path, size_t min_len, size_t max_len,
                                 std::vector<uint8_t>* out, bool* missing) {
  *missing = false;
  struct stat lst{};
  if (lstat(path.c_str(), &lst) != 0) {
    if (errno == ENOENT) *missing = true;
    return false;
  }
  if (!S_ISREG(lst.st_mode) || (lst.st_mode & 0777) != 0600) return false;
  if (lst.st_size < 0) return false;
  const size_t expected = static_cast<size_t>(lst.st_size);
  if (expected < min_len || expected > max_len) return false;

  int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  int fd = open(path.c_str(), flags);
  if (fd < 0) return false;

  struct stat fst{};
  if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || (fst.st_mode & 0777) != 0600 ||
      fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino ||
      static_cast<size_t>(fst.st_size) != expected) {
    close(fd);
    return false;
  }

  out->assign(expected, 0);
  size_t done = 0;
  while (done < expected) {
    ssize_t rc = read(fd, out->data() + done, expected - done);
    if (rc < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return false;
    }
    if (rc == 0) {
      close(fd);
      return false;
    }
    done += static_cast<size_t>(rc);
  }
  uint8_t extra = 0;
  ssize_t tail = read(fd, &extra, 1);
  close(fd);
  return tail == 0;
}

inline bool WriteAtomic0600(const std::string& dir, const char* leaf_name,
                            const uint8_t* data, size_t len) {
  struct stat dst{};
  if (lstat(dir.c_str(), &dst) != 0 || !S_ISDIR(dst.st_mode)) return false;

  const std::string final_path = dir + "/" + leaf_name;
  const std::string tmp_path = final_path + ".tmp";
  unlink(tmp_path.c_str());

  int flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  int fd = open(tmp_path.c_str(), flags, 0600);
  if (fd < 0) return false;

  bool ok = (fchmod(fd, 0600) == 0) && WriteFull(fd, data, len) && (fsync(fd) == 0);
  if (close(fd) != 0) ok = false;
  if (!ok) {
    unlink(tmp_path.c_str());
    return false;
  }

  if (rename(tmp_path.c_str(), final_path.c_str()) != 0) {
    unlink(tmp_path.c_str());
    return false;
  }

  int dir_flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
  dir_flags |= O_DIRECTORY;
#endif
  int dir_fd = open(dir.c_str(), dir_flags);
  if (dir_fd < 0) return false;
  bool dir_ok = (fsync(dir_fd) == 0);
  if (close(dir_fd) != 0) dir_ok = false;
  return dir_ok;
}

inline bool EnsureSeedInDir(const char* keystore_dir, const char* init_proc_path,
                            bool early_probe, bool* saw_missing_legacy_db,
                            bool* seed_ready, std::array<uint8_t, kRootSeedLen>* root_kek,
                            RandomFillFn rng_fn = &DefaultFillRandom) {
  if (*seed_ready) return true;
  if (!keystore_dir || !init_proc_path || !saw_missing_legacy_db || !root_kek || !rng_fn) {
    return false;
  }

  const std::string dir(keystore_dir);
  struct stat dir_st{};
  if (lstat(dir.c_str(), &dir_st) != 0) {
    if (errno == ENOENT && early_probe) {
      // Keystore directory has not been created by post-fs-data yet: this is a
      // fresh /data volume, never a legacy upgraded instance. Retry lazily on
      // the first KeyMint operation once post-fs-data has created the directory.
      *saw_missing_legacy_db = true;
    }
    return false;
  }
  if (!S_ISDIR(dir_st.st_mode)) return false;

  const std::string seed_path = dir + "/.km_seed";
  std::vector<uint8_t> loaded;
  bool missing = false;
  if (ReadExactChecked0600(seed_path, kRootSeedLen, kRootSeedLen, &loaded, &missing)) {
    memcpy(root_kek->data(), loaded.data(), kRootSeedLen);
    *seed_ready = true;
    return true;
  }
  if (!missing) {
    // Existing .km_seed has invalid permissions, wrong length, symlink, or I/O
    // failure: fail closed rather than overwriting or silently falling back.
    return false;
  }

  bool is_legacy = false;
  if (!*saw_missing_legacy_db) {
    const std::string db_path = dir + "/persistent.sqlite";
    struct stat db_st{};
    if (lstat(db_path.c_str(), &db_st) != 0) {
      if (errno != ENOENT) return false;
      *saw_missing_legacy_db = true;
    } else if (S_ISREG(db_st.st_mode)) {
      struct stat init_st{};
      if (stat(init_proc_path, &init_st) != 0) return false;
      is_legacy = StatMtimeBeforeCtime(db_st, init_st);
    } else {
      return false;
    }
  }

  std::array<uint8_t, kRootSeedLen> candidate{};
  if (!is_legacy) {
    if (!rng_fn(candidate.data(), candidate.size())) return false;
    if (IsAllZeroSeed(candidate)) candidate[0] = 1;
  }

  if (!WriteAtomic0600(dir, ".km_seed", candidate.data(), candidate.size())) {
    candidate.fill(0);
    return false;
  }

  *root_kek = candidate;
  *seed_ready = true;
  return true;
}

inline void PutLe32(std::vector<uint8_t>* buf, uint32_t v) {
  buf->push_back(static_cast<uint8_t>(v & 0xffu));
  buf->push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
  buf->push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
  buf->push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
}

inline uint32_t GetLe32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

inline bool SerializeBootConfig(const PersistedBootConfig& cfg, std::vector<uint8_t>* out) {
  if (cfg.vb_key.size() > kMaxBootBlobLen || cfg.vb_hash.size() > kMaxBootBlobLen) return false;
  out->clear();
  out->reserve(44 + cfg.vb_key.size() + cfg.vb_hash.size());
  out->insert(out->end(), std::begin(kBootMagic), std::end(kBootMagic));
  out->push_back(cfg.device_locked ? 1u : 0u);
  out->push_back(0u);
  out->push_back(0u);
  out->push_back(0u);
  PutLe32(out, cfg.os_version);
  PutLe32(out, cfg.os_patchlevel);
  PutLe32(out, cfg.vendor_patchlevel);
  PutLe32(out, cfg.boot_patchlevel);
  PutLe32(out, static_cast<uint32_t>(cfg.verified_boot_state));
  PutLe32(out, static_cast<uint32_t>(cfg.attest_version_tee));
  PutLe32(out, static_cast<uint32_t>(cfg.attest_version_strongbox));
  PutLe32(out, static_cast<uint32_t>(cfg.vb_key.size()));
  PutLe32(out, static_cast<uint32_t>(cfg.vb_hash.size()));
  out->insert(out->end(), cfg.vb_key.begin(), cfg.vb_key.end());
  out->insert(out->end(), cfg.vb_hash.begin(), cfg.vb_hash.end());
  return true;
}

inline bool ParseBootConfig(const std::vector<uint8_t>& raw, PersistedBootConfig* out) {
  if (raw.size() < 44) return false;
  if (memcmp(raw.data(), kBootMagic, sizeof(kBootMagic)) != 0) return false;
  if (raw[4] > 1 || raw[5] != 0 || raw[6] != 0 || raw[7] != 0) return false;

  const uint32_t vb_key_len = GetLe32(raw.data() + 36);
  const uint32_t vb_hash_len = GetLe32(raw.data() + 40);
  if (vb_key_len > kMaxBootBlobLen || vb_hash_len > kMaxBootBlobLen) return false;
  if (raw.size() != 44u + static_cast<size_t>(vb_key_len) + static_cast<size_t>(vb_hash_len)) {
    return false;
  }

  PersistedBootConfig parsed;
  parsed.device_locked = (raw[4] == 1);
  parsed.os_version = GetLe32(raw.data() + 8);
  parsed.os_patchlevel = GetLe32(raw.data() + 12);
  parsed.vendor_patchlevel = GetLe32(raw.data() + 16);
  parsed.boot_patchlevel = GetLe32(raw.data() + 20);
  parsed.verified_boot_state = static_cast<int32_t>(GetLe32(raw.data() + 24));
  parsed.attest_version_tee = static_cast<int32_t>(GetLe32(raw.data() + 28));
  parsed.attest_version_strongbox = static_cast<int32_t>(GetLe32(raw.data() + 32));
  parsed.vb_key.assign(raw.data() + 44, raw.data() + 44 + vb_key_len);
  parsed.vb_hash.assign(raw.data() + 44 + vb_key_len,
                        raw.data() + 44 + vb_key_len + vb_hash_len);
  *out = std::move(parsed);
  return true;
}

inline bool SaveBootConfigAtomic(const char* keystore_dir, const PersistedBootConfig& cfg) {
  if (!keystore_dir) return false;
  std::vector<uint8_t> encoded;
  if (!SerializeBootConfig(cfg, &encoded)) return false;
  return WriteAtomic0600(keystore_dir, ".km_boot", encoded.data(), encoded.size());
}

inline bool LoadBootConfigChecked(const char* keystore_dir, PersistedBootConfig* out,
                                  bool* corrupt) {
  *corrupt = false;
  if (!keystore_dir || !out) {
    *corrupt = true;
    return false;
  }
  const std::string path = std::string(keystore_dir) + "/.km_boot";
  std::vector<uint8_t> raw;
  bool missing = false;
  if (!ReadExactChecked0600(path, 44, 44 + 2 * kMaxBootBlobLen, &raw, &missing)) {
    if (!missing) *corrupt = true;
    return false;
  }
  if (!ParseBootConfig(raw, out)) {
    *corrupt = true;
    return false;
  }
  return true;
}

inline bool ParseDigitsRange(const char* s, size_t start, size_t count, int* out) {
  int val = 0;
  for (size_t i = 0; i < count; ++i) {
    char c = s[start + i];
    if (c < '0' || c > '9') return false;
    val = val * 10 + (c - '0');
  }
  *out = val;
  return true;
}

// Mirrors the daemon's Build.VERSION.RELEASE / SECURITY_PATCH / SDK_INT math so
// Boot #1 early-boot keys use the exact same OS/patchlevel tags as post-daemon
// TAs on fresh instances across Android 13, 15, and 16.
inline PersistedBootConfig DeriveBuildBootConfig(const char* release,
                                                 const char* security_patch,
                                                 const char* sdk) {
  PersistedBootConfig cfg;
  if (release && release[0] != '\0') {
    int parts[3] = {0, 0, 0};
    int idx = 0;
    const char* p = release;
    bool ok = true;
    while (*p != '\0' && idx < 3) {
      if (*p < '0' || *p > '9') {
        ok = false;
        break;
      }
      int v = 0;
      while (*p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        if (v > 999) {
          ok = false;
          break;
        }
        ++p;
      }
      if (!ok) break;
      parts[idx++] = v;
      if (*p == '.') {
        ++p;
        if (*p == '\0') {
          ok = false;
          break;
        }
      } else if (*p != '\0') {
        break;
      }
    }
    if (ok && parts[0] >= 13 && parts[0] <= 16 && parts[1] >= 0 && parts[1] <= 99 &&
        parts[2] >= 0 && parts[2] <= 99) {
      cfg.os_version = static_cast<uint32_t>(parts[0] * 10000 + parts[1] * 100 + parts[2]);
    }
  }

  if (security_patch && strlen(security_patch) == 10 && security_patch[4] == '-' &&
      security_patch[7] == '-') {
    int year = 0, month = 0, day = 0;
    if (ParseDigitsRange(security_patch, 0, 4, &year) &&
        ParseDigitsRange(security_patch, 5, 2, &month) &&
        ParseDigitsRange(security_patch, 8, 2, &day) &&
        year >= 2000 && month >= 1 && month <= 12 && day >= 1 && day <= 31) {
      cfg.os_patchlevel = static_cast<uint32_t>(year * 100 + month);
      const uint32_t full = static_cast<uint32_t>(year * 10000 + month * 100 + day);
      cfg.vendor_patchlevel = full;
      cfg.boot_patchlevel = full;
    }
  }

  if (sdk && sdk[0] != '\0') {
    char* end = nullptr;
    long v = strtol(sdk, &end, 10);
    if (end != sdk && *end == '\0' && v >= 29 && v <= 99) {
      const int32_t av = (v >= 36) ? 400 : ((v >= 34) ? 300 : 200);
      cfg.attest_version_tee = av;
      cfg.attest_version_strongbox = av;
    }
  }
  return cfg;
}

inline void AppendBytesSig(std::vector<uint8_t>* sig, const uint8_t* p, size_t n) {
  PutLe32(sig, static_cast<uint32_t>(n));
  if (p && n > 0) sig->insert(sig->end(), p, p + n);
}

inline void AppendStrSig(std::vector<uint8_t>* sig, const char* s) {
  if (!s) {
    PutLe32(sig, 0xffffffffu);
    return;
  }
  const size_t n = strlen(s);
  AppendBytesSig(sig, reinterpret_cast<const uint8_t*>(s), n);
}

}  // namespace km_persist

#endif  // TEESIM_KEYMINT_PERSISTENCE_H
