#!/usr/bin/env bash
# Deterministic zero-Gradle / zero-AAR standalone Android API 35 APK builder for io.shafthq.rogterm.android.
# Pipeline: aapt2 compile -> aapt2 link -> javac --release 17 -> d8 --min-api 29 -> zip -> zipalign -> apksigner
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-/tmp/android-sdk}"
BUILD_TOOLS_VERSION="${BUILD_TOOLS_VERSION:-35.0.0}"
PLATFORM_VERSION="${PLATFORM_VERSION:-android-35}"

AAPT2="$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/aapt2"
D8="$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/d8"
ZIPALIGN="${ZIPALIGN_BIN:-$(command -v zipalign || echo "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/zipalign")}"
APKSIGNER="${APKSIGNER_BIN:-$(command -v apksigner || echo "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/apksigner")}"
ANDROID_JAR="$ANDROID_SDK_ROOT/platforms/$PLATFORM_VERSION/android.jar"

if [ ! -f "$ANDROID_JAR" ]; then
  echo "ERROR: Missing $ANDROID_JAR" >&2
  exit 1
fi

BUILD_DIR="$SCRIPT_DIR/build/standalone"
RES_ZIP="$BUILD_DIR/compiled_res.zip"
GEN_SRC_DIR="$BUILD_DIR/gen"
CLASSES_DIR="$BUILD_DIR/classes"
DEX_DIR="$BUILD_DIR/dex"
UNALIGNED_APK="$BUILD_DIR/rogterm-android-unaligned.apk"
ALIGNED_APK="$BUILD_DIR/rogterm-android-aligned.apk"
SIGNED_APK="$BUILD_DIR/rogterm-android-release-signed.apk"
DEFAULT_CORE_JAR="$SCRIPT_DIR/../protocol-core/target/protocol-core-1.0.0.jar"
ROGTERM_CORE_CLASSES="${ROGTERM_CORE_CLASSES:-$DEFAULT_CORE_JAR}"
KEYSTORE_PATH="${ROGTERM_RELEASE_STORE_FILE:-$BUILD_DIR/rogterm-build.p12}"
KEYSTORE_PASS="${ROGTERM_RELEASE_STORE_PASSWORD:-rogterm-quantum-2026}"
KEY_ALIAS="${ROGTERM_RELEASE_KEY_ALIAS:-chaos-pocket-terminal}"

rm -rf "$BUILD_DIR"
mkdir -p "$GEN_SRC_DIR" "$CLASSES_DIR" "$DEX_DIR" "$SCRIPT_DIR/src/main/assets"

echo "[1/7] Compiling Android resources with aapt2..."
"$AAPT2" compile \
  --dir "$SCRIPT_DIR/src/main/res" \
  -o "$RES_ZIP"

echo "[2/7] Linking AndroidManifest.xml + resources against API 35..."
"$AAPT2" link \
  -I "$ANDROID_JAR" \
  --manifest "$SCRIPT_DIR/src/main/AndroidManifest.xml" \
  --java "$GEN_SRC_DIR" \
  --min-sdk-version 29 \
  --target-sdk-version 35 \
  -A "$SCRIPT_DIR/src/main/assets" \
  -o "$UNALIGNED_APK" \
  "$RES_ZIP"

echo "[3/7] Compiling Java 17 sources against android.jar (API 35)..."
JAVA_SOURCES=()
while IFS= read -r -d '' file; do
  JAVA_SOURCES+=("$file")
done < <(find "$GEN_SRC_DIR" "$SCRIPT_DIR/src/main/java" -name "*.java" -print0)

if [ -n "${ROGTERM_CORE_CLASSES:-}" ] && [ -e "$ROGTERM_CORE_CLASSES" ]; then
  CLASSPATH="$ANDROID_JAR:$ROGTERM_CORE_CLASSES"
else
  while IFS= read -r -d '' stub_file; do
    JAVA_SOURCES+=("$stub_file")
  done < <(find "$SCRIPT_DIR/stubs/src/main/java" -name "*.java" -print0)
  CLASSPATH="$ANDROID_JAR"
fi

javac \
  --release 17 \
  -encoding UTF-8 \
  -Xlint:all,-serial \
  -Werror \
  -cp "$CLASSPATH" \
  -d "$CLASSES_DIR" \
  "${JAVA_SOURCES[@]}"

echo "[4/7] Dexing Java 17 bytecode with d8 (--min-api 29)..."
D8_INPUTS=()
while IFS= read -r -d '' cls; do
  D8_INPUTS+=("$cls")
done < <(find "$CLASSES_DIR" -name "*.class" -print0)

if [ -n "${ROGTERM_CORE_CLASSES:-}" ] && [ -f "$ROGTERM_CORE_CLASSES" ]; then
  D8_INPUTS+=("$ROGTERM_CORE_CLASSES")
fi

"$D8" \
  --release \
  --min-api 29 \
  --lib "$ANDROID_JAR" \
  --output "$DEX_DIR" \
  "${D8_INPUTS[@]}"

echo "[5/7] Packaging classes.dex into APK..."
(cd "$DEX_DIR" && zip -q -0 -u "$UNALIGNED_APK" classes*.dex)

echo "[6/7] Page-aligning APK (4-byte / page alignment) with zipalign..."
"$ZIPALIGN" -f -p 4 "$UNALIGNED_APK" "$ALIGNED_APK"
"$ZIPALIGN" -c -v 4 "$ALIGNED_APK" >/dev/null

echo "[7/7] Signing APK (v2 + v3 schemes) & verifying with apksigner..."
if [ ! -f "$KEYSTORE_PATH" ]; then
keytool -genkeypair \
  -keystore "$KEYSTORE_PATH" \
  -storetype PKCS12 \
  -storepass "$KEYSTORE_PASS" \
  -keypass "$KEYSTORE_PASS" \
  -alias "$KEY_ALIAS" \
  -keyalg EC \
  -keysize 256 \
  -sigalg SHA256withECDSA \
  -validity 3650 \
  -dname "CN=ShaftHQ ROG Term, OU=ChaosEngine, O=ShaftHQ, L=Giza, C=EG" >/dev/null 2>&1
fi

"$APKSIGNER" sign \
  --ks "$KEYSTORE_PATH" \
  --ks-pass "pass:$KEYSTORE_PASS" \
  --key-pass "pass:$KEYSTORE_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$SIGNED_APK" \
  "$ALIGNED_APK"

"$APKSIGNER" verify --verbose --print-certs "$SIGNED_APK"
APK_BYTES="$(stat -c%s "$SIGNED_APK")"
echo "=== BUILD SUCCEEDED: $SIGNED_APK (${APK_BYTES} bytes) ==="
