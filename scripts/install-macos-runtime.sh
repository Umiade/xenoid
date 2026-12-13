#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
source "$ROOT/scripts/android-sdk-root.sh"

DRY=0
RUNTIME_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    --runtime-only) RUNTIME_ONLY=1 ;;
    --with-build-tools) RUNTIME_ONLY=0 ;;
  esac
done
SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
NDK_VERSION="$(xenoid_ndk_version)"
# SDK CMake ships both cmake and ninja; the KeyMint build prefers it over PATH.
CMAKE_VERSION="3.22.1"
read -r BASE_IMAGE BASE_IMAGE_ID < <(
  PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}" python3 -c \
    'from xenoid.config import DEFAULT_IMAGE, DEFAULT_IMAGE_ID; print(DEFAULT_IMAGE, DEFAULT_IMAGE_ID)'
)
BASE_IMAGE_REPOSITORY="${BASE_IMAGE%:*}"
BASE_IMAGE_DIRECT="$BASE_IMAGE_REPOSITORY@$BASE_IMAGE_ID"
BASE_IMAGE_MIRROR="docker.m.daocloud.io/$BASE_IMAGE_REPOSITORY@$BASE_IMAGE_ID"
BINDER_SETUP='set -e; if ! sudo modprobe binder_linux 2>/dev/null; then sudo apt-get update -qq && sudo apt-get install -y -qq linux-modules-extra-$(uname -r) && sudo modprobe binder_linux; fi; sudo mkdir -p /dev/binderfs; mountpoint -q /dev/binderfs || sudo mount -t binder binder /dev/binderfs; test -e /dev/binderfs/binder-control'

sdkmanager_path() {
  if command -v sdkmanager >/dev/null 2>&1; then
    command -v sdkmanager
    return 0
  fi
  for candidate in \
    /opt/homebrew/bin/sdkmanager \
    /usr/local/bin/sdkmanager \
    /opt/homebrew/share/android-commandlinetools/cmdline-tools/latest/bin/sdkmanager \
    /usr/local/share/android-commandlinetools/cmdline-tools/latest/bin/sdkmanager; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

COLIMA_MEMORY_GB="${XENOID_COLIMA_MEMORY_GB:-}"
if [[ -z "$COLIMA_MEMORY_GB" ]]; then
  physical_bytes="$(sysctl -n hw.memsize 2>/dev/null || printf 0)"
  [[ "$physical_bytes" =~ ^[0-9]+$ ]] || physical_bytes=0
  if (( physical_bytes >= 24 * 1024 * 1024 * 1024 )); then
    COLIMA_MEMORY_GB=12
  else
    COLIMA_MEMORY_GB=8
  fi
fi
[[ "$COLIMA_MEMORY_GB" =~ ^[0-9]+$ ]] && (( COLIMA_MEMORY_GB >= 8 && COLIMA_MEMORY_GB <= 256 )) || {
  echo "XENOID_COLIMA_MEMORY_GB must be an integer between 8 and 256" >&2
  exit 64
}
COLIMA_START="colima start --arch aarch64 --vm-type vz --memory $COLIMA_MEMORY_GB --cpu 8 --disk 120"

if [[ "$RUNTIME_ONLY" == 1 ]]; then
  cmds=(
    "brew install docker docker-buildx colima android-platform-tools scrcpy"
    "register Homebrew docker-buildx in the Docker CLI plugin directory"
    "docker --context colima buildx version"
    "$COLIMA_START"
    "docker --context colima pull --platform linux/arm64 $BASE_IMAGE_DIRECT (content-addressed mirror fallback)"
    "colima ssh -- sh -c '<ensure binder_linux and mount binderfs>'"
  )
else
  cmds=(
    "brew install docker docker-buildx colima android-platform-tools scrcpy openjdk@17 rustup"
    "register Homebrew docker-buildx in the Docker CLI plugin directory"
    "docker --context colima buildx version"
    "rustup toolchain install stable --profile minimal"
    "rustup target add --toolchain stable aarch64-linux-android"
    "rustup run stable cargo install --locked cargo-ndk (when cargo ndk is unavailable)"
    "brew link --force openjdk@17"
    "brew install --cask android-commandlinetools"
    "sdkmanager --sdk_root=$SDK_ROOT --licenses"
    "sdkmanager --sdk_root=$SDK_ROOT platform-tools platforms;android-35 build-tools;35.0.0 ndk;$NDK_VERSION cmake;$CMAKE_VERSION"
    "$COLIMA_START"
    "docker --context colima pull --platform linux/arm64 $BASE_IMAGE_DIRECT (content-addressed mirror fallback)"
    "colima ssh -- sh -c '<ensure binder_linux and mount binderfs>'"
  )
fi
if [[ "$DRY" == 1 ]]; then
  printf '{"ok":true,"dryRun":true,"commands":['
  first=1
  for command in "${cmds[@]}"; do
    [[ $first -eq 0 ]] && printf ','
    first=0
    python3 -c 'import json,sys; print(json.dumps(sys.argv[1]), end="")' "$command"
  done
  printf ']}\n'
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "install-runtime supports macOS only; install Docker, ADB, JDK, Android SDK, and Android NDK with the Linux package manager" >&2
  exit 2
fi
if [[ "$(uname -m)" != "arm64" ]]; then
  echo "install-runtime requires Apple Silicon" >&2
  exit 2
fi
if ! command -v brew >/dev/null 2>&1; then
  cat >&2 <<'MSG'
Homebrew is required for automatic macOS runtime installation.
Install Homebrew first: https://brew.sh
MSG
  exit 127
fi

if [[ "$RUNTIME_ONLY" == 1 ]]; then
  BREW_PKGS=(docker docker-buildx colima android-platform-tools scrcpy)
else
  BREW_PKGS=(docker docker-buildx colima android-platform-tools scrcpy openjdk@17 rustup)
fi
if brew install "${BREW_PKGS[@]}"; then
  :
else
  brew_status=$?
  if brew list --formula docker-completion >/dev/null 2>&1; then
    cat >&2 <<'MSG'
Xenoid detected the deprecated Homebrew docker-completion formula.
Current Docker formulae provide the same shell-completion files. If Homebrew
reported docker completion link conflicts above, migrate once and retry:
  brew uninstall docker-completion
  brew link docker
  type -a docker
  ./xenoid install-runtime
Avoid `brew link --overwrite docker`; it leaves conflicting formula ownership.
MSG
  fi
  exit "$brew_status"
fi
BUILDX_BIN="$(brew --prefix docker-buildx)/bin/docker-buildx"
BUILDX_LINK="${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins/docker-buildx"
[[ -x "$BUILDX_BIN" ]] || {
  echo "Homebrew docker-buildx did not provide a usable plugin" >&2
  exit 127
}
if [[ -e "$BUILDX_LINK" && ! -L "$BUILDX_LINK" ]]; then
  echo "An unmanaged docker-buildx file occupies the CLI plugin path; move it aside and retry" >&2
  exit 1
fi
mkdir -p "$(dirname "$BUILDX_LINK")"
ln -sfn "$BUILDX_BIN" "$BUILDX_LINK"
docker --context colima buildx version >/dev/null

if [[ "$RUNTIME_ONLY" == 0 ]]; then
  # KeyMint builds need a rustup-managed stable toolchain with the Android std,
  # plus cargo-ndk. Homebrew's rustup is keg-only, so put its proxies first; that
  # also keeps a Homebrew `rust` formula's cargo from shadowing the proxies.
  export PATH="$(brew --prefix rustup)/bin:$HOME/.cargo/bin:$PATH"
  rustup toolchain install stable --profile minimal
  rustup target add --toolchain stable aarch64-linux-android
  if ! rustup run stable cargo ndk --version >/dev/null 2>&1; then
    rustup run stable cargo install --locked cargo-ndk
  fi

  JDK_PREFIX="$(brew --prefix openjdk@17)"
  JAVA_HOME="$JDK_PREFIX/libexec/openjdk.jdk/Contents/Home"
  [[ -x "$JAVA_HOME/bin/java" ]] || {
    echo "Homebrew openjdk@17 did not provide a usable JDK" >&2
    exit 127
  }
  export JAVA_HOME
  export PATH="$JAVA_HOME/bin:$PATH"
  brew link --force openjdk@17
  brew install --cask android-commandlinetools
  SDKMANAGER="$(sdkmanager_path)" || {
    echo "sdkmanager was not installed by the android-commandlinetools cask" >&2
    exit 127
  }
  mkdir -p "$SDK_ROOT"
  (
    set +o pipefail
    yes | "$SDKMANAGER" --sdk_root="$SDK_ROOT" --licenses >/dev/null
  )
  "$SDKMANAGER" --sdk_root="$SDK_ROOT" \
    "platform-tools" \
    "platforms;android-35" \
    "build-tools;35.0.0" \
    "ndk;$NDK_VERSION" \
    "cmake;$CMAKE_VERSION"
fi

$COLIMA_START
if docker --context colima pull --platform linux/arm64 "$BASE_IMAGE_DIRECT"; then
  BASE_IMAGE_SOURCE="$BASE_IMAGE_DIRECT"
else
  BASE_IMAGE_SOURCE="$BASE_IMAGE_MIRROR"
  docker --context colima pull --platform linux/arm64 "$BASE_IMAGE_SOURCE"
fi
ACTUAL_BASE_IMAGE_ID="$(docker --context colima image inspect --format '{{.Id}}' "$BASE_IMAGE_SOURCE")"
if [[ "$ACTUAL_BASE_IMAGE_ID" != "$BASE_IMAGE_ID" ]]; then
  echo "redroid base image identity mismatch: expected $BASE_IMAGE_ID" >&2
  exit 1
fi
docker --context colima image tag "$BASE_IMAGE_SOURCE" "$BASE_IMAGE"
colima ssh -- sh -c "$BINDER_SETUP"


for command in docker colima adb scrcpy; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "required command is unavailable after installation: $command" >&2
    exit 127
  }
done
if [[ "$RUNTIME_ONLY" == 0 ]]; then
  for command in javac keytool jarsigner; do
    command -v "$command" >/dev/null 2>&1 || {
      echo "required command is unavailable after installation: $command" >&2
      exit 127
    }
  done
  [[ -x "$SDK_ROOT/build-tools/35.0.0/aapt2" ]] || {
    echo "Android build-tools 35.0.0 are unavailable under $SDK_ROOT" >&2
    exit 127
  }
  [[ -x "$SDK_ROOT/build-tools/35.0.0/apksigner" ]] || {
    echo "Android apksigner 35.0.0 is unavailable under $SDK_ROOT" >&2
    exit 127
  }
  [[ -f "$SDK_ROOT/platforms/android-35/android.jar" ]] || {
    echo "Android platform 35 is unavailable under $SDK_ROOT" >&2
    exit 127
  }
  NDK_CLANG="$(find "$SDK_ROOT/ndk/$NDK_VERSION/toolchains/llvm/prebuilt" -type f -name aarch64-linux-android21-clang -perm -111 -print -quit 2>/dev/null || true)"
  [[ -n "$NDK_CLANG" ]] || {
    echo "Android NDK $NDK_VERSION does not provide aarch64-linux-android21-clang" >&2
    exit 127
  }
  for tool in cmake ninja; do
    [[ -x "$SDK_ROOT/cmake/$CMAKE_VERSION/bin/$tool" ]] || {
      echo "Android SDK CMake $CMAKE_VERSION does not provide $tool" >&2
      exit 127
    }
  done
  rustup run stable rustc --version >/dev/null 2>&1 || {
    echo "the rustup stable toolchain is unavailable after installation" >&2
    exit 127
  }
  case "$(rustup target list --toolchain stable --installed 2>/dev/null)" in
    *aarch64-linux-android*) ;;
    *)
      echo "the rustup stable toolchain lacks the aarch64-linux-android target" >&2
      exit 127
      ;;
  esac
  rustup run stable cargo ndk --version >/dev/null 2>&1 || {
    echo "cargo-ndk is unavailable after installation" >&2
    exit 127
  }
fi
docker --context colima info >/dev/null
docker --context colima image inspect "$BASE_IMAGE" >/dev/null
colima ssh -- test -e /dev/binderfs/binder-control

cat <<'MSG'
Runtime dependencies are ready. Start Xenoid with:
  ./xenoid up
MSG
