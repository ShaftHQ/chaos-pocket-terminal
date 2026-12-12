#!/usr/bin/env bash
# Deterministic zero-Gradle / zero-AAR standalone Android API 35 APK builder for io.shafthq.rogterm.android.
# Pipeline: stage 0600 AndroidManifest.merged.xml -> aapt2 compile -> aapt2 link -> javac --release 17 -> d8 --min-api 29 -> zip -X -> zipalign -> apksigner (env: secrets, RETRO-CARBON-16)
set -euo pipefail

RUN_JVM_TESTS=0
for arg in "$@"; do
  case "$arg" in
    --run-jvm-tests)
      RUN_JVM_TESTS=1
      ;;
    -h|--help)
      echo "Usage: bash android-app/build-apk.sh [--run-jvm-tests]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$arg'. Usage: bash android-app/build-apk.sh [--run-jvm-tests]" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/tmp/android-sdk}}"
BUILD_TOOLS_VERSION="${BUILD_TOOLS_VERSION:-35.0.0}"
PLATFORM_VERSION="${PLATFORM_VERSION:-android-35}"
M2_REPO="${MAVEN_REPO_LOCAL:-$HOME/.m2/repository}"

IS_WINDOWS=0
case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*)
    IS_WINDOWS=1
    ;;
esac

resolve_sdk_bin() {
  local base="$1"
  if [ "$IS_WINDOWS" -eq 1 ]; then
    if [ -f "${base}.bat" ]; then
      printf '%s\n' "${base}.bat"
      return 0
    fi
    if [ -f "${base}.exe" ]; then
      printf '%s\n' "${base}.exe"
      return 0
    fi
  fi
  printf '%s\n' "$base"
}

to_host_path() {
  local p="$1"
  if [ "$IS_WINDOWS" -eq 1 ] && command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$p"
  else
    printf '%s\n' "$p"
  fi
}

CP_SEP=":"
if [ "$IS_WINDOWS" -eq 1 ]; then
  CP_SEP=";"
fi

AAPT2="$(resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/aapt2")"
D8="$(resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/d8")"
ZIPALIGN="${ZIPALIGN_BIN:-$(command -v zipalign 2>/dev/null || resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/zipalign")}"
APKSIGNER="${APKSIGNER_BIN:-$(command -v apksigner 2>/dev/null || resolve_sdk_bin "$ANDROID_SDK_ROOT/build-tools/$BUILD_TOOLS_VERSION/apksigner")}"
ANDROID_JAR="$ANDROID_SDK_ROOT/platforms/$PLATFORM_VERSION/android.jar"

# Preflight all required Android SDK & JDK binaries up front.
if [ ! -f "$ANDROID_JAR" ]; then
  echo "ERROR: Missing Android platform JAR: $ANDROID_JAR" >&2
  exit 1
fi
for sdk_tool in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER"; do
  if [ ! -e "$sdk_tool" ] && ! command -v "$sdk_tool" >/dev/null 2>&1; then
    echo "ERROR: Missing Android Build-Tools binary: $sdk_tool" >&2
    exit 1
  fi
  if [ "$IS_WINDOWS" -eq 0 ] && [ ! -x "$sdk_tool" ]; then
    echo "ERROR: Non-executable Android Build-Tools binary: $sdk_tool" >&2
    exit 1
  fi
done
for host_tool in javac java keytool python3; do
  if ! command -v "$host_tool" >/dev/null 2>&1; then
    echo "ERROR: Required build tool '$host_tool' is not installed on PATH." >&2
    exit 1
  fi
done

discover_protocol_core_jar() {
  local candidate
  for candidate in "$REPO_ROOT"/protocol-core/target/protocol-core-*.jar; do
    [ -f "$candidate" ] || continue
    case "$(basename "$candidate")" in
      *-sources.jar|*-javadoc.jar|*-tests.jar|original-*)
        continue
        ;;
    esac
    printf '%s\n' "$candidate"
    return 0
  done
  return 1
}

if [ -n "${ROGTERM_CORE_CLASSES:-}" ]; then
  if [ ! -e "$ROGTERM_CORE_CLASSES" ]; then
    echo "ERROR: Explicit ROGTERM_CORE_CLASSES path does not exist: $ROGTERM_CORE_CLASSES" >&2
    exit 1
  fi
else
  if ! ROGTERM_CORE_CLASSES="$(discover_protocol_core_jar)"; then
    if ! command -v mvn >/dev/null 2>&1; then
      echo "ERROR: protocol-core JAR not found under protocol-core/target/ and 'mvn' is unavailable to build it." >&2
      exit 1
    fi
    echo "[preflight] Building protocol-core JAR via Maven..."
    mvn -B -ntp "-Dmaven.repo.local=$M2_REPO" -f "$REPO_ROOT/pom.xml" -pl protocol-core package -DskipTests
    if ! ROGTERM_CORE_CLASSES="$(discover_protocol_core_jar)"; then
      echo "ERROR: Failed to locate built protocol-core-*.jar in $REPO_ROOT/protocol-core/target/" >&2
      exit 1
    fi
  fi
fi

BUILD_DIR="$SCRIPT_DIR/build/standalone"
MERGED_MANIFEST="$BUILD_DIR/AndroidManifest.merged.xml"
RES_ZIP="$BUILD_DIR/compiled_res.zip"
GEN_SRC_DIR="$BUILD_DIR/gen"
CLASSES_DIR="$BUILD_DIR/classes"
TEST_CLASSES_DIR="$BUILD_DIR/test-classes"
DEX_DIR="$BUILD_DIR/dex"
UNALIGNED_APK="$BUILD_DIR/rogterm-android-unaligned.apk"
ALIGNED_APK="$BUILD_DIR/rogterm-android-aligned.apk"
SIGNED_APK="$BUILD_DIR/rogterm-android-release-signed.apk"
KEYSTORE_PATH="${ROGTERM_RELEASE_STORE_FILE:-$BUILD_DIR/rogterm-build.p12}"
STORE_PASS="${ROGTERM_RELEASE_STORE_PASSWORD:-rogterm-quantum-2026}"
KEY_PASS="${ROGTERM_RELEASE_KEY_PASSWORD:-$STORE_PASS}"
KEY_ALIAS="${ROGTERM_RELEASE_KEY_ALIAS:-chaos-pocket-terminal}"

rm -rf "$BUILD_DIR"
mkdir -p "$GEN_SRC_DIR" "$CLASSES_DIR" "$DEX_DIR" "$SCRIPT_DIR/src/main/assets"

# Stage 0600 AndroidManifest.merged.xml inside $BUILD_DIR without mutating tracked src/main/AndroidManifest.xml.
python3 - "$SCRIPT_DIR/src/main/AndroidManifest.xml" "$SCRIPT_DIR/src/main/assets/rogterm-lock.properties" "$MERGED_MANIFEST" << 'PY'
import os, pathlib, re, sys

src_manifest = pathlib.Path(sys.argv[1])
lock_props = pathlib.Path(sys.argv[2])
dst_manifest = pathlib.Path(sys.argv[3])

xml = src_manifest.read_text(encoding="utf-8")
oauth_client_id = ""
if lock_props.is_file():
    for raw_line in lock_props.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        if "=" in stripped:
            k, v = stripped.split("=", 1)
        elif ":" in stripped:
            k, v = stripped.split(":", 1)
        else:
            continue
        if k.strip() == "GOOGLE_OAUTH_CLIENT_ID":
            oauth_client_id = v.strip().replace("\\:", ":").replace("\\=", "=").replace("\\\\", "\\")
            break

suffix = ".apps.googleusercontent.com"
if oauth_client_id.endswith(suffix):
    prefix = oauth_client_id[: -len(suffix)]
    if prefix and not prefix.startswith(("rogterm-", "unsealed-")):
        if not re.fullmatch(r"[A-Za-z0-9._-]+", prefix):
            raise SystemExit(f"ERROR: Invalid characters in GOOGLE_OAUTH_CLIENT_ID prefix: {prefix!r}")
        rev_scheme = f"com.googleusercontent.apps.{prefix}"
        if rev_scheme not in xml:
            anchor = 'android:scheme="io.shafthq.rogterm.android" />'
            if anchor not in xml:
                raise SystemExit("ERROR: Expected OAuth scheme anchor missing from AndroidManifest.xml")
            overlay = anchor + f'\n                <data android:path="/oauth2redirect" android:scheme="{rev_scheme}" />'
            xml = xml.replace(anchor, overlay, 1)

old_umask = os.umask(0o077)
try:
    fd = os.open(str(dst_manifest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(xml)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(dst_manifest, 0o600)
finally:
    os.umask(old_umask)
PY

echo "[1/7] Compiling Android resources with aapt2..."
"$AAPT2" compile \
  --dir "$SCRIPT_DIR/src/main/res" \
  -o "$RES_ZIP"

echo "[2/7] Linking staged AndroidManifest.merged.xml + resources against API 35..."
"$AAPT2" link \
  -I "$ANDROID_JAR" \
  --manifest "$MERGED_MANIFEST" \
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
done < <(find "$GEN_SRC_DIR" "$SCRIPT_DIR/src/main/java" -name "*.java" -print0 | sort -z)

CLASSPATH="$(to_host_path "$ANDROID_JAR")${CP_SEP}$(to_host_path "$ROGTERM_CORE_CLASSES")"

javac \
  --release 17 \
  -encoding UTF-8 \
  -Xlint:all,-serial \
  -Werror \
  -cp "$CLASSPATH" \
  -d "$CLASSES_DIR" \
  "${JAVA_SOURCES[@]}"

if [ "$RUN_JVM_TESTS" -eq 1 ]; then
  TEST_SRC_ROOT="$SCRIPT_DIR/src/test/java"
  TEST_SOURCES=()
  if [ -d "$TEST_SRC_ROOT" ]; then
    while IFS= read -r -d '' tfile; do
      TEST_SOURCES+=("$tfile")
    done < <(find "$TEST_SRC_ROOT" -name "*.java" -print0 | sort -z)
  fi

  if [ "${#TEST_SOURCES[@]}" -eq 0 ]; then
    echo "[jvm-tests] No Android JVM test sources found under src/test/java; skipping."
  else
    echo "[jvm-tests] Compiling & executing pure-JVM Android TestNG suite (${#TEST_SOURCES[@]} source file(s))..."
    TESTNG_JAR="$(find "$M2_REPO/org/testng/testng" -name "testng-*.jar" ! -name "*-sources.jar" ! -name "*-javadoc.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -z "$TESTNG_JAR" ] && command -v mvn >/dev/null 2>&1; then
      mvn -B -ntp "-Dmaven.repo.local=$M2_REPO" -f "$REPO_ROOT/pom.xml" -pl protocol-core test-compile >/dev/null
      TESTNG_JAR="$(find "$M2_REPO/org/testng/testng" -name "testng-*.jar" ! -name "*-sources.jar" ! -name "*-javadoc.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    fi
    if [ -z "$TESTNG_JAR" ]; then
      echo "ERROR: Could not locate TestNG JAR under $M2_REPO for --run-jvm-tests." >&2
      exit 1
    fi
    JCOMMANDER_JAR="$(find "$M2_REPO/org/jcommander/jcommander" "$M2_REPO/com/beust/jcommander" -name "jcommander-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    SLF4J_API_JAR="$(find "$M2_REPO/org/slf4j/slf4j-api" -name "slf4j-api-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    SLF4J_SIMPLE_JAR="$(find "$M2_REPO/org/slf4j/slf4j-simple" -name "slf4j-simple-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"
    JQUERY_JAR="$(find "$M2_REPO/org/webjars/jquery" -name "jquery-*.jar" ! -name "*-sources.jar" 2>/dev/null | sort -V | tail -n 1 || true)"

    TEST_CP="$(to_host_path "$CLASSES_DIR")${CP_SEP}$(to_host_path "$ROGTERM_CORE_CLASSES")${CP_SEP}$(to_host_path "$ANDROID_JAR")${CP_SEP}$(to_host_path "$TESTNG_JAR")"
    for extra_jar in "$JCOMMANDER_JAR" "$SLF4J_API_JAR" "$SLF4J_SIMPLE_JAR" "$JQUERY_JAR"; do
      if [ -n "$extra_jar" ] && [ -f "$extra_jar" ]; then
        TEST_CP="${TEST_CP}${CP_SEP}$(to_host_path "$extra_jar")"
      fi
    done

    mkdir -p "$TEST_CLASSES_DIR"
    javac \
      --release 17 \
      -encoding UTF-8 \
      -Xlint:all,-serial \
      -Werror \
      -cp "$TEST_CP" \
      -d "$TEST_CLASSES_DIR" \
      "${TEST_SOURCES[@]}"

    TEST_CLASSES=()
    while IFS= read -r fqcn; do
      [ -n "$fqcn" ] && TEST_CLASSES+=("$fqcn")
    done < <(
      python3 - "$TEST_SRC_ROOT" << 'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
for jf in sorted(root.rglob("*Test.java")):
    rel = jf.relative_to(root).with_suffix("")
    print(".".join(rel.parts))
PY
    )

    if [ "${#TEST_CLASSES[@]}" -eq 0 ]; then
      echo "ERROR: Zero *Test.java classes discovered under $TEST_SRC_ROOT." >&2
      exit 1
    fi

    java -ea \
      -cp "$(to_host_path "$TEST_CLASSES_DIR")${CP_SEP}${TEST_CP}" \
      org.testng.TestNG \
      -d "$BUILD_DIR/testng-reports" \
      -testclass "$(IFS=,; echo "${TEST_CLASSES[*]}")"
  fi
fi

echo "[4/7] Dexing Java 17 bytecode with d8 (--min-api 29)..."
D8_INPUTS=()
while IFS= read -r -d '' cls; do
  D8_INPUTS+=("$cls")
done < <(find "$CLASSES_DIR" -name "*.class" -print0 | sort -z)

if [ -f "$ROGTERM_CORE_CLASSES" ]; then
  D8_INPUTS+=("$ROGTERM_CORE_CLASSES")
elif [ -d "$ROGTERM_CORE_CLASSES" ]; then
  while IFS= read -r -d '' core_cls; do
    D8_INPUTS+=("$core_cls")
  done < <(find "$ROGTERM_CORE_CLASSES" -name "*.class" -print0 | sort -z)
fi

"$D8" \
  --release \
  --min-api 29 \
  --lib "$ANDROID_JAR" \
  --output "$DEX_DIR" \
  "${D8_INPUTS[@]}"

echo "[5/7] Packaging classes.dex into APK (reproducible zip -X / python zipfile)..."
if command -v zip >/dev/null 2>&1; then
  (cd "$DEX_DIR" && TZ=UTC zip -q -X -0 -u "$UNALIGNED_APK" classes*.dex)
else
  python3 - "$DEX_DIR" "$UNALIGNED_APK" << 'PY'
import pathlib, sys, zipfile
dex_dir = pathlib.Path(sys.argv[1])
apk_path = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(apk_path, "a", compression=zipfile.ZIP_STORED) as zf:
    for dex in sorted(dex_dir.glob("classes*.dex")):
        info = zipfile.ZipInfo(dex.name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_STORED
        zf.writestr(info, dex.read_bytes())
PY
fi

echo "[6/7] Page-aligning APK (4-byte / page alignment) with zipalign..."
"$ZIPALIGN" -f -p 4 "$UNALIGNED_APK" "$ALIGNED_APK"
"$ZIPALIGN" -c -v 4 "$ALIGNED_APK" >/dev/null

echo "[7/7] Signing APK (v2 + v3 schemes via env: secrets) & verifying with apksigner..."
if [ ! -f "$KEYSTORE_PATH" ]; then
  (
    umask 077
    ROGTERM_BUILD_KS_PASS="$STORE_PASS" \
    ROGTERM_BUILD_KEY_PASS="$KEY_PASS" \
    keytool -genkeypair \
      -keystore "$KEYSTORE_PATH" \
      -storetype PKCS12 \
      -storepass:env ROGTERM_BUILD_KS_PASS \
      -keypass:env ROGTERM_BUILD_KEY_PASS \
      -alias "$KEY_ALIAS" \
      -keyalg EC \
      -keysize 256 \
      -sigalg SHA256withECDSA \
      -validity 3650 \
      -dname "CN=Chaos Pocket Terminal Build Signer, OU=MobileSecurity, O=ShaftHQ" >/dev/null 2>&1
  )
fi

ROGTERM_BUILD_KS_PASS="$STORE_PASS" \
ROGTERM_BUILD_KEY_PASS="$KEY_PASS" \
"$APKSIGNER" sign \
  --ks "$KEYSTORE_PATH" \
  --ks-pass env:ROGTERM_BUILD_KS_PASS \
  --key-pass env:ROGTERM_BUILD_KEY_PASS \
  --ks-key-alias "$KEY_ALIAS" \
  --v1-signing-enabled false \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$SIGNED_APK" \
  "$ALIGNED_APK"

"$APKSIGNER" verify --verbose --print-certs "$SIGNED_APK"
APK_BYTES="$(wc -c < "$SIGNED_APK" | tr -d '[:space:]')"
echo "=== BUILD SUCCEEDED: $SIGNED_APK (${APK_BYTES} bytes) ==="
