#!/usr/bin/env bash
set -euo pipefail

TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIRMWARE_DIR="$(cd "$TEST_DIR/.." && pwd)"
LIBDEPS_DIR="$FIRMWARE_DIR/.pio/libdeps/cardputer"
CRYPTO_DIR="$LIBDEPS_DIR/Crypto"
JSON_INC_DIR="$LIBDEPS_DIR/ArduinoJson/src"

if [[ ! -d "$CRYPTO_DIR" || ! -d "$JSON_INC_DIR" ]]; then
  echo "PlatformIO libdeps not found under '$LIBDEPS_DIR'. Run 'pio run' in /firmware first." >&2
  exit 1
fi

CXX="${CXX:-}"
if [[ -z "$CXX" ]]; then
  if command -v clang++ >/dev/null 2>&1; then
    CXX="clang++"
  elif command -v g++ >/dev/null 2>&1; then
    CXX="g++"
  else
    echo "No host C++ compiler found (install clang++ or g++)." >&2
    exit 1
  fi
fi

BUILD_DIR="$FIRMWARE_DIR/.pio/host_tests"
mkdir -p "$BUILD_DIR"
OUT_BIN="$BUILD_DIR/r00t_host_tests"

"$CXX" -std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter \
  -DARDUINO=10819 \
  -DARDUINOJSON_ENABLE_PROGMEM=0 \
  -DARDUINOJSON_ENABLE_ARDUINO_STRING=1 \
  -DARDUINOJSON_ENABLE_ARDUINO_STREAM=1 \
  -DR00T_FW_VERSION='"0.1.0"' \
  -DR00T_SCHEMA_VERSION=1 \
  -I "$TEST_DIR/mocks" \
  -I "$FIRMWARE_DIR/include" \
  -I "$CRYPTO_DIR" \
  -I "$JSON_INC_DIR" \
  "$TEST_DIR/test_main.cpp" \
  "$TEST_DIR/mocks/host_mocks.cpp" \
  "$FIRMWARE_DIR/src/vault_crypto.cpp" \
  "$FIRMWARE_DIR/src/storage_sd.cpp" \
  "$FIRMWARE_DIR/src/ctf_engine.cpp" \
  "$FIRMWARE_DIR/src/auth_manager.cpp" \
  "$FIRMWARE_DIR/src/nvs_vault.cpp" \
  "$CRYPTO_DIR/Crypto.cpp" \
  "$CRYPTO_DIR/Hash.cpp" \
  "$CRYPTO_DIR/SHA256.cpp" \
  "$CRYPTO_DIR/SHA512.cpp" \
  "$CRYPTO_DIR/BigNumberUtil.cpp" \
  "$CRYPTO_DIR/Curve25519.cpp" \
  "$CRYPTO_DIR/Ed25519.cpp" \
  "$CRYPTO_DIR/BlockCipher.cpp" \
  "$CRYPTO_DIR/Cipher.cpp" \
  "$CRYPTO_DIR/AESCommon.cpp" \
  "$CRYPTO_DIR/AES256.cpp" \
  "$CRYPTO_DIR/AuthenticatedCipher.cpp" \
  "$CRYPTO_DIR/GF128.cpp" \
  "$CRYPTO_DIR/GHASH.cpp" \
  "$CRYPTO_DIR/GCM.cpp" \
  -o "$OUT_BIN"

exec "$OUT_BIN" "$@"
