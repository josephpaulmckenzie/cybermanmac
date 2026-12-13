#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
TOOLS="$HOME/workspace/.tools"
export JAVA_HOME="$TOOLS/jdk" ANDROID_HOME="$TOOLS/android-sdk" KOTLINC_HOME="$TOOLS/kotlinc"
export PATH="$JAVA_HOME/bin:$PATH"
BT="$ANDROID_HOME/build-tools/34.0.0"
ANDROID_JAR="$ANDROID_HOME/platforms/android-34/android.jar"
OUT=build/manual
rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex"
sed 's|<manifest |<manifest package="com.joseph.cybermanmac" |' \
  android/app/src/main/AndroidManifest.xml > "$OUT/AndroidManifest.xml"
"$BT/aapt2" link -o "$OUT/base.apk" -I "$ANDROID_JAR" \
  --manifest "$OUT/AndroidManifest.xml" \
  --min-sdk-version 26 --target-sdk-version 34 \
  --version-code 5 --version-name 2.3
find android/app/src/main/java -name '*.kt' > "$OUT/sources.txt"
"$KOTLINC_HOME/bin/kotlinc" @"$OUT/sources.txt" -classpath "$ANDROID_JAR" \
  -jvm-target 17 -d "$OUT/classes.jar"
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$OUT/dex" \
  "$OUT/classes.jar" "$KOTLINC_HOME/lib/kotlin-stdlib.jar"
cp "$OUT/base.apk" "$OUT/unsigned.apk"
(cd "$OUT/dex" && zip -q ../unsigned.apk classes.dex)
"$BT/zipalign" -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
KEYSTORE=build/debug.keystore
if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -keystore "$KEYSTORE" -storepass android \
    -alias androiddebugkey -keypass android -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
"$BT/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android \
  --key-pass pass:android --out "$OUT/cybermanmac.apk" "$OUT/aligned.apk"
"$BT/apksigner" verify --verbose "$OUT/cybermanmac.apk" | head -5
"$BT/aapt2" dump badging "$OUT/cybermanmac.apk" | head -5
cp "$OUT/cybermanmac.apk" "$HOME/Desktop/cybermanmac-2.3.apk"
echo "Built: $HOME/Desktop/cybermanmac-2.3.apk"
