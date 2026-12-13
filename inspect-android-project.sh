#!/bin/bash

set -uo pipefail

ROOT="$HOME/Downloads/cybermanmac"
ANDROID="$ROOT/android"

section() {
  printf '\n\n========== %s ==========\n' "$1"
}

if [[ ! -d "$ROOT" ]]; then
  echo "ERROR: CybermanMac repository not found: $ROOT"
  exit 1
fi

section "SYSTEM"
sw_vers
printf 'Java: '
java -version 2>&1 | head -n 3 || true

section "REPOSITORY ROOT"
ls -lah "$ROOT"

section "ANDROID DIRECTORY"
if [[ -d "$ANDROID" ]]; then
  find "$ANDROID" -maxdepth 4 \
    \( -name '.gradle' -o -name 'build' -o -name '.git' \) -prune \
    -o -type f -print | sort
else
  echo "ERROR: Android directory not found."
  exit 1
fi

section "GRADLE CONFIGURATION FILES"
find "$ROOT" -maxdepth 5 -type f \
  \( -name 'settings.gradle' \
  -o -name 'settings.gradle.kts' \
  -o -name 'build.gradle' \
  -o -name 'build.gradle.kts' \
  -o -name 'gradle.properties' \
  -o -name 'gradle-wrapper.properties' \
  -o -name 'libs.versions.toml' \
  -o -name 'gradlew' \) \
  -print | sort

section "ANDROID BUILD FILES"
for file in \
  "$ANDROID/build.gradle" \
  "$ANDROID/build.gradle.kts" \
  "$ANDROID/settings.gradle" \
  "$ANDROID/settings.gradle.kts" \
  "$ANDROID/gradle.properties" \
  "$ANDROID/gradle/wrapper/gradle-wrapper.properties" \
  "$ANDROID/app/build.gradle" \
  "$ANDROID/app/build.gradle.kts"
do
  if [[ -f "$file" ]]; then
    printf '\n--- %s ---\n' "${file#$ROOT/}"
    cat "$file"
  fi
done

section "GRADLE WRAPPER"
if [[ -x "$ANDROID/gradlew" ]]; then
  echo "Executable Gradle wrapper found."
  "$ANDROID/gradlew" --version 2>&1 | head -n 35 || true
elif [[ -f "$ANDROID/gradlew" ]]; then
  echo "Gradle wrapper exists but is not executable."
else
  echo "No Gradle wrapper found in Android directory."
fi

section "EXISTING APK BUILD SCRIPT"
if [[ -f "$ROOT/build-apk.sh" ]]; then
  cat "$ROOT/build-apk.sh"
else
  echo "build-apk.sh not found."
fi

section "README BUILD INSTRUCTIONS"
if [[ -f "$ROOT/README.md" ]]; then
  grep -in -A 8 -B 4 \
    -E 'android|gradle|build|apk|install' \
    "$ROOT/README.md" | head -n 250 || true
else
  echo "README.md not found."
fi

section "EXISTING APK FILES"
find "$ROOT" -maxdepth 5 -type f \
  \( -name '*.apk' -o -name '*.aab' \) \
  -exec ls -lh {} \; 2>/dev/null || true

section "ANDROID SOURCE FILES"
find "$ANDROID/app/src" -type f \
  \( -name '*.kt' -o -name '*.java' -o -name 'AndroidManifest.xml' \) \
  -print 2>/dev/null | sort

section "INSPECTION COMPLETE"
echo "No project files were modified."
