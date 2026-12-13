# CybermanMac 2.1 UI redesign

This is a visual-only redesign pass on the existing native Kotlin Android app.
The Go Mac agent, API routes, pairing protocol, authentication, file confinement,
remote input handling, screenshot gestures, terminal password flow, and automation
execution paths are unchanged.

## Applied changes

- Replaced the flat charcoal palette with a deep navy control-center palette.
- Added layered blue-black cards with subtle borders and elevation.
- Added a blue gradient primary-button treatment and larger touch targets.
- Reworked the app header into a compact branded control-center header with a
  Settings shortcut.
- Restyled the bottom navigation with a clearer selected state and improved
  tap height while retaining all seven existing destinations.
- Updated the Android package build metadata to versionCode 3 / versionName 2.1.

## Build

Run `./build-apk.sh` in the original build environment. It expects the Android SDK,
JDK, and Kotlin compiler under `~/workspace/.tools`, and the existing signing
keystore at `build/debug.keystore` to preserve upgrade compatibility with the
previous APK. Do not delete or regenerate that keystore if you need an in-place
upgrade over an already installed build.

## Validation limitation

The source archive was updated here, but this environment does not contain the
Android SDK (`android.jar`, `aapt2`, or `d8`) required to compile/sign an APK.
The resulting APK must be built and installed on the Mac using the project's
configured toolchain, then smoke-tested on the Moto G.
